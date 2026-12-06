package flp

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const (
	MetaEntryPath  = ".FLP/meta.json"
	FilesEntryPath = ".FLP/files.tsv"
)

var (
	magicZstd = []byte{0x28, 0xb5, 0x2f, 0xfd}
	magicGzip = []byte{0x1f, 0x8b}
	magicXZ   = []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}
)

type OptDepend struct {
	Pkg    string `json:"pkg"`
	Reason string `json:"reason"`
}

type Meta struct {
	MetaVersion int         `json:"meta_version"`
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Release     int         `json:"release"`
	Arch        string      `json:"arch"`
	Description string      `json:"description,omitempty"`
	Homepage    string      `json:"homepage,omitempty"`
	Licenses    []string    `json:"licenses"`
	Tags        []string    `json:"tags"`
	Builder     string      `json:"builder,omitempty"`
	BuildTime   int64       `json:"build_time"`
	InstallSize int64       `json:"install_size"`
	Essential   bool        `json:"essential"`
	MultiArch   string      `json:"multi_arch"`
	Impact      string      `json:"impact"`
	Depends     []string    `json:"depends"`
	OptDepends  []OptDepend `json:"optdepends,omitempty"`
	Provides    []string    `json:"provides"`
	Conflicts   []string    `json:"conflicts"`
	Replaces    []string    `json:"replaces"`
	Backup      []string    `json:"backup"`
	Notices     []string    `json:"notices,omitempty"`
}

type HeaderInfo struct {
	Meta     Meta
	Commands []CommandEntry
	SHA256   string
	FileSize int64
}

type CommandEntry struct {
	Command string `json:"command"`
	Path    string `json:"path"`
}

// ReadHeader reads only the leading .FLP/meta.json and .FLP/files.tsv from a .flp archive
// (auto-detecting zstd/gzip/xz/uncompressed via Magic Bytes) and computes the archive SHA256.
func ReadHeader(flpPath string) (*HeaderInfo, error) {
	sha, size, err := hashFile(flpPath)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(flpPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	dec, err := openDecompressor(f)
	if err != nil {
		return nil, fmt.Errorf("decompress %s: %w", flpPath, err)
	}
	defer dec.Close()

	tr := tar.NewReader(dec)
	var meta *Meta
	var cmds []CommandEntry
	gotFiles := false

	for i := 0; i < 4; i++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar header %s: %w", flpPath, err)
		}
		switch hdr.Name {
		case MetaEntryPath:
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			var m Meta
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("parse %s: %w", MetaEntryPath, err)
			}
			meta = &m
		case FilesEntryPath:
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			cmds = extractCommandsFromTSV(string(raw))
			gotFiles = true
		default:
			if meta != nil {
				return &HeaderInfo{Meta: *meta, Commands: cmds, SHA256: sha, FileSize: size}, nil
			}
		}
		if meta != nil && gotFiles {
			return &HeaderInfo{Meta: *meta, Commands: cmds, SHA256: sha, FileSize: size}, nil
		}
	}

	if meta == nil {
		return nil, fmt.Errorf("%s missing from archive header of %s", MetaEntryPath, flpPath)
	}
	return &HeaderInfo{Meta: *meta, Commands: cmds, SHA256: sha, FileSize: size}, nil
}

func openDecompressor(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return nil, err
	}
	switch {
	case len(head) >= 4 && bytes.Equal(head[:4], magicZstd):
		zr, err := zstd.NewReader(br)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(zr), nil
	case len(head) >= 2 && bytes.Equal(head[:2], magicGzip):
		return gzip.NewReader(br)
	case len(head) >= 6 && bytes.Equal(head[:6], magicXZ):
		xr, err := xz.NewReader(br)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(xr), nil
	default:
		return io.NopCloser(br), nil
	}
}

func extractCommandsFromTSV(tsv string) []CommandEntry {
	binPrefixes := []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"}
	seen := make(map[string]struct{})
	var cmds []CommandEntry

	for _, line := range strings.Split(tsv, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 2 {
			continue
		}
		p, typ := cols[0], cols[1]
		if typ != "reg" && typ != "sym" && typ != "lnk" {
			continue
		}
		for _, prefix := range binPrefixes {
			if strings.HasPrefix(p, prefix) {
				rest := strings.TrimPrefix(p, prefix)
				if rest == "" || strings.Contains(rest, "/") {
					continue
				}
				cmdName := path.Base(p)
				key := cmdName + "\x00" + p
				if _, ok := seen[key]; !ok {
					seen[key] = struct{}{}
					cmds = append(cmds, CommandEntry{Command: cmdName, Path: p})
				}
				break
			}
		}
	}

	sort.Slice(cmds, func(i, j int) bool {
		if cmds[i].Command != cmds[j].Command {
			return cmds[i].Command < cmds[j].Command
		}
		return cmds[i].Path < cmds[j].Path
	})
	return cmds
}

func hashFile(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
