package repo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/flmpst/fmpm-repo/internal/flp"
	"github.com/flmpst/fmpm-repo/internal/pgp"
	"github.com/klauspost/compress/zstd"
)

const (
	FormatVersion      = 2
	DefaultExpiryHours = 24 * 14 // 14 days
)

type ReleaseFileRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Release struct {
	FormatVersion int                       `json:"format_version"`
	Channel       string                    `json:"channel"`
	Repo          string                    `json:"repo"`
	Arch          string                    `json:"arch"`
	Serial        int64                     `json:"serial"`
	GeneratedAt   int64                     `json:"generated_at"`
	ExpiresAt     int64                     `json:"expires_at"`
	Files         map[string]ReleaseFileRef `json:"files"`
}

type PackageIndexEntry struct {
	flp.Meta
	Filename string `json:"filename"` // relative path from repo root, e.g. pool/z/zlib/zlib-1.3.1-1-x86_64.flp
	SHA256   string `json:"sha256"`
	FileSize int64  `json:"file_size"`
}

type PackagesIndex struct {
	FormatVersion int                 `json:"format_version"`
	Packages      []PackageIndexEntry `json:"packages"`
}

type CommandIndexEntry struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	PkgName string `json:"pkg_name"`
	PkgArch string `json:"pkg_arch"`
}

type CommandsIndex struct {
	FormatVersion int                 `json:"format_version"`
	Commands      []CommandIndexEntry `json:"commands"`
}

type PublishOptions struct {
	PrivKeyPath string
	Passphrase  string
	ExpiryHours int
}

// Init initializes an empty static FMPM v2 repository directory structure.
func Init(dir, channel, repoName, arch string, opts PublishOptions) (*Release, error) {
	if channel == "" || repoName == "" || arch == "" {
		return nil, fmt.Errorf("channel, repo, and arch are required")
	}
	for _, sub := range []string{"by-hash", "pool"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0755); err != nil {
			return nil, err
		}
	}

	rel := &Release{
		FormatVersion: FormatVersion,
		Channel:       channel,
		Repo:          repoName,
		Arch:          arch,
		Serial:        0,
		Files:         map[string]ReleaseFileRef{},
	}
	return writeAndSignIndex(dir, rel, nil, nil, opts)
}

// Add copies one or more .flp packages into pool/, regenerates by-hash indexes, and atomically updates Release.json.
func Add(dir string, flpPaths []string, opts PublishOptions) (*Release, error) {
	rel, err := readRelease(dir)
	if err != nil {
		return nil, fmt.Errorf("read existing Release.json (run init first): %w", err)
	}

	for _, src := range flpPaths {
		info, err := flp.ReadHeader(src)
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", src, err)
		}
		if info.Meta.Arch != rel.Arch && info.Meta.Arch != "noarch" && info.Meta.Arch != "any" {
			return nil, fmt.Errorf("arch mismatch for %s: package is %q, repo is %q",
				filepath.Base(src), info.Meta.Arch, rel.Arch)
		}

		destRel := poolRelPath(info.Meta.Name, filepath.Base(src))
		destFull := filepath.Join(dir, filepath.FromSlash(destRel))
		if err := os.MkdirAll(filepath.Dir(destFull), 0755); err != nil {
			return nil, err
		}
		if err := atomicCopy(src, destFull); err != nil {
			return nil, fmt.Errorf("copy %s to pool: %w", src, err)
		}
	}

	return Rebuild(dir, opts)
}

// Rebuild scans all .flp packages under pool/, generates new content-addressed by-hash/*.json.zst,
// increments serial, signs Release.json, and atomically replaces Release.json + Release.json.sig.
func Rebuild(dir string, opts PublishOptions) (*Release, error) {
	rel, err := readRelease(dir)
	if err != nil {
		return nil, err
	}

	poolDir := filepath.Join(dir, "pool")
	var pkgs []PackageIndexEntry
	var cmds []CommandIndexEntry

	err = filepath.Walk(poolDir, func(full string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.IsDir() || !strings.HasSuffix(info.Name(), ".flp") {
			return nil
		}
		hdr, err := flp.ReadHeader(full)
		if err != nil {
			return fmt.Errorf("scan %s: %w", full, err)
		}
		relPath, err := filepath.Rel(dir, full)
		if err != nil {
			return err
		}
		pkgs = append(pkgs, PackageIndexEntry{
			Meta:     hdr.Meta,
			Filename: filepath.ToSlash(relPath),
			SHA256:   hdr.SHA256,
			FileSize: hdr.FileSize,
		})
		for _, c := range hdr.Commands {
			cmds = append(cmds, CommandIndexEntry{
				Command: c.Command,
				Path:    c.Path,
				PkgName: hdr.Meta.Name,
				PkgArch: hdr.Meta.Arch,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		if pkgs[i].Arch != pkgs[j].Arch {
			return pkgs[i].Arch < pkgs[j].Arch
		}
		if pkgs[i].Version != pkgs[j].Version {
			return pkgs[i].Version < pkgs[j].Version
		}
		return pkgs[i].Release < pkgs[j].Release
	})

	sort.Slice(cmds, func(i, j int) bool {
		if cmds[i].Command != cmds[j].Command {
			return cmds[i].Command < cmds[j].Command
		}
		return cmds[i].PkgName < cmds[j].PkgName
	})

	return writeAndSignIndex(dir, rel, pkgs, cmds, opts)
}

// Verify validates Release.json.sig (if pubKeyPath != ""), expiry, by-hash index hashes, and all pool .flp hashes.
func Verify(dir, pubKeyPath string) (*Release, int, error) {
	relPath := filepath.Join(dir, "Release.json")
	relRaw, err := os.ReadFile(relPath)
	if err != nil {
		return nil, 0, fmt.Errorf("read Release.json: %w", err)
	}

	if pubKeyPath != "" {
		sigRaw, err := os.ReadFile(relPath + ".sig")
		if err != nil {
			return nil, 0, fmt.Errorf("read Release.json.sig: %w", err)
		}
		if _, err := pgp.VerifyDetached(relRaw, sigRaw, pubKeyPath); err != nil {
			return nil, 0, err
		}
	}

	var rel Release
	if err := json.Unmarshal(relRaw, &rel); err != nil {
		return nil, 0, fmt.Errorf("parse Release.json: %w", err)
	}
	if rel.ExpiresAt > 0 && time.Now().Unix() > rel.ExpiresAt {
		return nil, 0, fmt.Errorf("Release.json expired at %s", time.Unix(rel.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}

	// Verify by-hash files
	var pkgIdx PackagesIndex
	for key, ref := range rel.Files {
		full := filepath.Join(dir, filepath.FromSlash(ref.Path))
		gotHash, err := sha256File(full)
		if err != nil {
			return nil, 0, fmt.Errorf("missing index file %s: %w", ref.Path, err)
		}
		if gotHash != ref.SHA256 {
			return nil, 0, fmt.Errorf("hash mismatch for %s: got %s, want %s", ref.Path, gotHash, ref.SHA256)
		}
		if key == "packages" {
			raw, err := decompressZstdFile(full)
			if err != nil {
				return nil, 0, err
			}
			if err := json.Unmarshal(raw, &pkgIdx); err != nil {
				return nil, 0, fmt.Errorf("parse packages index: %w", err)
			}
		}
	}

	// Verify every .flp referenced in packages index
	for _, p := range pkgIdx.Packages {
		full := filepath.Join(dir, filepath.FromSlash(p.Filename))
		gotHash, err := sha256File(full)
		if err != nil {
			return nil, 0, fmt.Errorf("missing package %s: %w", p.Filename, err)
		}
		if gotHash != p.SHA256 {
			return nil, 0, fmt.Errorf("package hash mismatch %s: got %s, want %s", p.Filename, gotHash, p.SHA256)
		}
	}

	return &rel, len(pkgIdx.Packages), nil
}

// GC prunes old .flp versions beyond keepVersions per (name, arch) and removes unreferenced by-hash indexes.
func GC(dir string, keepVersions int, opts PublishOptions) (removedPkgs, removedHashes int, err error) {
	if keepVersions < 1 {
		keepVersions = 1
	}
	rel, err := readRelease(dir)
	if err != nil {
		return 0, 0, err
	}

	// Load current packages index to group by (name, arch)
	pkgRef, ok := rel.Files["packages"]
	if ok {
		raw, err := decompressZstdFile(filepath.Join(dir, filepath.FromSlash(pkgRef.Path)))
		if err != nil {
			return 0, 0, err
		}
		var idx PackagesIndex
		if err := json.Unmarshal(raw, &idx); err != nil {
			return 0, 0, err
		}

		groups := make(map[string][]PackageIndexEntry)
		for _, p := range idx.Packages {
			key := p.Name + "@" + p.Arch
			groups[key] = append(groups[key], p)
		}
		for _, list := range groups {
			if len(list) <= keepVersions {
				continue
			}
			// Keep newest by BuildTime (fallback to Release/Version)
			sort.Slice(list, func(i, j int) bool {
				if list[i].BuildTime != list[j].BuildTime {
					return list[i].BuildTime > list[j].BuildTime
				}
				return list[i].Release > list[j].Release
			})
			for _, old := range list[keepVersions:] {
				_ = os.Remove(filepath.Join(dir, filepath.FromSlash(old.Filename)))
				removedPkgs++
			}
		}
	}

	if removedPkgs > 0 {
		rel, err = Rebuild(dir, opts)
		if err != nil {
			return removedPkgs, 0, err
		}
	}

	// Prune unreferenced files in by-hash/
	referenced := make(map[string]bool)
	for _, ref := range rel.Files {
		referenced[filepath.Base(ref.Path)] = true
	}
	byHashDir := filepath.Join(dir, "by-hash")
	entries, err := os.ReadDir(byHashDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || referenced[e.Name()] {
				continue
			}
			_ = os.Remove(filepath.Join(byHashDir, e.Name()))
			removedHashes++
		}
	}
	return removedPkgs, removedHashes, nil
}

func writeAndSignIndex(dir string, rel *Release, pkgs []PackageIndexEntry, cmds []CommandIndexEntry, opts PublishOptions) (*Release, error) {
	if pkgs == nil {
		pkgs = []PackageIndexEntry{}
	}
	if cmds == nil {
		cmds = []CommandIndexEntry{}
	}

	pkgRef, err := writeByHashZstd(dir, "packages", PackagesIndex{
		FormatVersion: FormatVersion,
		Packages:      pkgs,
	})
	if err != nil {
		return nil, err
	}
	cmdRef, err := writeByHashZstd(dir, "commands", CommandsIndex{
		FormatVersion: FormatVersion,
		Commands:      cmds,
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	expiryHours := opts.ExpiryHours
	if expiryHours <= 0 {
		expiryHours = DefaultExpiryHours
	}

	rel.FormatVersion = FormatVersion
	rel.Serial++
	rel.GeneratedAt = now
	rel.ExpiresAt = now + int64(expiryHours)*3600
	rel.Files = map[string]ReleaseFileRef{
		"packages": pkgRef,
		"commands": cmdRef,
	}

	relBytes, err := json.MarshalIndent(rel, "", "  ")
	if err != nil {
		return nil, err
	}
	relBytes = append(relBytes, '\n')

	if opts.PrivKeyPath != "" {
		sigBytes, err := pgp.SignDetached(relBytes, opts.PrivKeyPath, opts.Passphrase)
		if err != nil {
			return nil, err
		}
		if err := atomicWriteFile(filepath.Join(dir, "Release.json.sig"), sigBytes, 0644); err != nil {
			return nil, err
		}
	}

	// Atomically publish Release.json LAST so CDN/clients never see a half-published index.
	if err := atomicWriteFile(filepath.Join(dir, "Release.json"), relBytes, 0644); err != nil {
		return nil, err
	}
	return rel, nil
}

func writeByHashZstd(dir, prefix string, payload any) (ReleaseFileRef, error) {
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return ReleaseFileRef{}, err
	}

	var zbuf bytes.Buffer
	zw, err := zstd.NewWriter(&zbuf, zstd.WithEncoderLevel(zstd.SpeedBetterCompression))
	if err != nil {
		return ReleaseFileRef{}, err
	}
	if _, err := zw.Write(rawJSON); err != nil {
		return ReleaseFileRef{}, err
	}
	if err := zw.Close(); err != nil {
		return ReleaseFileRef{}, err
	}

	compressed := zbuf.Bytes()
	sum := sha256.Sum256(compressed)
	hexSum := hex.EncodeToString(sum[:])
	relPath := fmt.Sprintf("by-hash/%s.%s.json.zst", prefix, hexSum[:16])
	fullPath := filepath.Join(dir, filepath.FromSlash(relPath))

	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		return ReleaseFileRef{}, err
	}
	if err := atomicWriteFile(fullPath, compressed, 0644); err != nil {
		return ReleaseFileRef{}, err
	}
	return ReleaseFileRef{
		Path:   relPath,
		SHA256: hexSum,
		Size:   int64(len(compressed)),
	}, nil
}

func readRelease(dir string) (*Release, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "Release.json"))
	if err != nil {
		return nil, err
	}
	var rel Release
	if err := json.Unmarshal(raw, &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func poolRelPath(pkgName, filename string) string {
	bucket := "_"
	for _, r := range strings.ToLower(pkgName) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			bucket = string(r)
			break
		}
	}
	return fmt.Sprintf("pool/%s/%s/%s", bucket, pkgName, filename)
}

func atomicWriteFile(dest string, data []byte, mode os.FileMode) error {
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func atomicCopy(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dest + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func decompressZstdFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}
