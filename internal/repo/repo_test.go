package repo

import (
	"archive/tar"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flmpst/fmpm-repo/internal/flp"
	"github.com/flmpst/fmpm-repo/internal/pgp"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

func makeTestFLP(t *testing.T, path string, meta flp.Meta, filesTSV string, useXZ bool) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var tw *tar.Writer
	var closeComp func() error
	if useXZ {
		xw, err := xz.NewWriter(f)
		if err != nil {
			t.Fatal(err)
		}
		tw = tar.NewWriter(xw)
		closeComp = xw.Close
	} else {
		zw, err := zstd.NewWriter(f)
		if err != nil {
			t.Fatal(err)
		}
		tw = tar.NewWriter(zw)
		closeComp = zw.Close
	}

	metaBytes, _ := json.Marshal(meta)
	writeEntry := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}

	writeEntry(flp.MetaEntryPath, metaBytes)
	writeEntry(flp.FilesEntryPath, []byte(filesTSV))
	writeEntry("usr/bin/demo", []byte("#!/bin/sh\necho ok\n"))

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closeComp(); err != nil {
		t.Fatal(err)
	}
}

func TestRepoLifecycleSignVerifyAndGC(t *testing.T) {
	tmp := t.TempDir()
	pub, sec, _, err := pgp.GenerateKeyPair("Test Repo", "test", "repo@flmp.uk")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pubPath := filepath.Join(tmp, "pub.asc")
	secPath := filepath.Join(tmp, "sec.asc")
	_ = os.WriteFile(pubPath, []byte(pub), 0644)
	_ = os.WriteFile(secPath, []byte(sec), 0600)

	repoDir := filepath.Join(tmp, "repo")
	opts := PublishOptions{PrivKeyPath: secPath}

	rel1, err := Init(repoDir, "rolling", "core", "x86_64", opts)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if rel1.Serial != 1 {
		t.Fatalf("expected serial=1, got %d", rel1.Serial)
	}

	// Build two versions (one zstd, one xz) to test multi-compression header scan + GC
	pkg1 := filepath.Join(tmp, "demo-1.0-1-x86_64.flp")
	pkg2 := filepath.Join(tmp, "demo-1.1-1-x86_64.flp")
	tsv := "/usr/bin/demo\treg\t0755\t0\t0\t18\tabc\t-\n"
	makeTestFLP(t, pkg1, flp.Meta{MetaVersion: 2, Name: "demo", Version: "1.0", Release: 1, Arch: "x86_64", BuildTime: 1000}, tsv, false)
	makeTestFLP(t, pkg2, flp.Meta{MetaVersion: 2, Name: "demo", Version: "1.1", Release: 1, Arch: "x86_64", BuildTime: 2000}, tsv, true)

	rel2, err := Add(repoDir, []string{pkg1, pkg2}, opts)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if rel2.Serial != 2 {
		t.Fatalf("expected serial=2, got %d", rel2.Serial)
	}

	// Verify signature + all by-hash + all pool hashes
	vrel, count, err := Verify(repoDir, pubPath)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if count != 2 || vrel.Serial != 2 {
		t.Fatalf("unexpected verify result: count=%d serial=%d", count, vrel.Serial)
	}

	// Check CNF commands index contains "demo"
	cmdRaw, err := decompressZstdFile(filepath.Join(repoDir, filepath.FromSlash(rel2.Files["commands"].Path)))
	if err != nil {
		t.Fatalf("read commands index: %v", err)
	}
	var cmdIdx CommandsIndex
	if err := json.Unmarshal(cmdRaw, &cmdIdx); err != nil {
		t.Fatalf("unmarshal commands: %v", err)
	}
	if len(cmdIdx.Commands) == 0 || cmdIdx.Commands[0].Command != "demo" {
		t.Fatalf("expected CNF command 'demo', got %+v", cmdIdx.Commands)
	}

	// Tamper detection: corrupting Release.json must fail OpenPGP verification
	origRel, _ := os.ReadFile(filepath.Join(repoDir, "Release.json"))
	_ = os.WriteFile(filepath.Join(repoDir, "Release.json"), append(origRel, ' '), 0644)
	if _, _, err := Verify(repoDir, pubPath); err == nil {
		t.Fatalf("expected Verify to fail on tampered Release.json")
	}
	_ = os.WriteFile(filepath.Join(repoDir, "Release.json"), origRel, 0644)

	// GC keeping only 1 version should drop 1.0 and prune stale by-hash files
	rp, rh, err := GC(repoDir, 1, opts)
	if err != nil {
		t.Fatalf("GC failed: %v", err)
	}
	if rp != 1 || rh == 0 {
		t.Fatalf("expected removedPkgs=1 and removedHashes>0, got rp=%d rh=%d", rp, rh)
	}

	_, countAfter, err := Verify(repoDir, pubPath)
	if err != nil || countAfter != 1 {
		t.Fatalf("Verify after GC failed: count=%d err=%v", countAfter, err)
	}
}
