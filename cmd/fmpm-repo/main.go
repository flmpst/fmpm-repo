package main

import (
	"flag"
	"fmt"
	"os"

	"codeberg.org/flmp/fmpm-repo/internal/pgp"
	"codeberg.org/flmp/fmpm-repo/internal/repo"
)

const version = "2.0.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "init":
		os.Exit(cmdInit(os.Args[2:]))
	case "add":
		os.Exit(cmdAdd(os.Args[2:]))
	case "rebuild":
		os.Exit(cmdRebuild(os.Args[2:]))
	case "verify":
		os.Exit(cmdVerify(os.Args[2:]))
	case "gc":
		os.Exit(cmdGC(os.Args[2:]))
	case "keygen":
		os.Exit(cmdKeygen(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("fmpm-repo %s (FMPM v2)\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `fmpm-repo - FMPM v2 Static Repository Manager

Usage:
  fmpm-repo <command> [options] [args]

Commands:
  init      Initialize a new static repository directory
  add       Add .flp package(s) to pool/ and atomically publish indexes
  rebuild   Rescan pool/ and republish by-hash indexes & Release.json
  verify    Verify Release.json.sig, expiry, index hashes, and all pool .flp hashes
  gc        Prune old package versions and unreferenced by-hash indexes
  keygen    Generate an ASCII-armored OpenPGP keypair (pure Go)
  version   Show version`)
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	channel := fs.String("channel", "rolling", "Distribution channel")
	name := fs.String("repo", "core", "Repository name")
	arch := fs.String("arch", "x86_64", "Target architecture")
	key := fs.String("key", "", "Armored OpenPGP private key path for signing Release.json")
	pass := fs.String("passphrase", "", "Private key passphrase")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: fmpm-repo init [options] <repo-dir>")
		return 1
	}
	rel, err := repo.Init(fs.Arg(0), *channel, *name, *arch, repo.PublishOptions{
		PrivKeyPath: *key,
		Passphrase:  *pass,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init failed: %v\n", err)
		return 1
	}
	fmt.Printf("Initialized %s/%s/%s (serial=%d)\n", rel.Channel, rel.Repo, rel.Arch, rel.Serial)
	return 0
}

func cmdAdd(args []string) int {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	key := fs.String("key", "", "Armored OpenPGP private key path")
	pass := fs.String("passphrase", "", "Private key passphrase")
	_ = fs.Parse(args)

	if fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "usage: fmpm-repo add [options] <repo-dir> <pkg.flp>...")
		return 1
	}
	rel, err := repo.Add(fs.Arg(0), fs.Args()[1:], repo.PublishOptions{
		PrivKeyPath: *key,
		Passphrase:  *pass,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "add failed: %v\n", err)
		return 1
	}
	fmt.Printf("Published %s/%s/%s (serial=%d, packages=%s)\n",
		rel.Channel, rel.Repo, rel.Arch, rel.Serial, rel.Files["packages"].Path)
	return 0
}

func cmdRebuild(args []string) int {
	fs := flag.NewFlagSet("rebuild", flag.ExitOnError)
	key := fs.String("key", "", "Armored OpenPGP private key path")
	pass := fs.String("passphrase", "", "Private key passphrase")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: fmpm-repo rebuild [options] <repo-dir>")
		return 1
	}
	rel, err := repo.Rebuild(fs.Arg(0), repo.PublishOptions{
		PrivKeyPath: *key,
		Passphrase:  *pass,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "rebuild failed: %v\n", err)
		return 1
	}
	fmt.Printf("Rebuilt %s/%s/%s (serial=%d)\n", rel.Channel, rel.Repo, rel.Arch, rel.Serial)
	return 0
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fs.String("pub", "", "Armored OpenPGP public key path")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: fmpm-repo verify [-pub key.asc] <repo-dir>")
		return 1
	}
	rel, count, err := repo.Verify(fs.Arg(0), *pub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Printf("OK: %s/%s/%s (serial=%d, verified %d packages)\n", rel.Channel, rel.Repo, rel.Arch, rel.Serial, count)
	return 0
}

func cmdGC(args []string) int {
	fs := flag.NewFlagSet("gc", flag.ExitOnError)
	keep := fs.Int("keep", 3, "Number of recent versions to keep per package")
	key := fs.String("key", "", "Armored OpenPGP private key path")
	pass := fs.String("passphrase", "", "Private key passphrase")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: fmpm-repo gc [options] <repo-dir>")
		return 1
	}
	rp, rh, err := repo.GC(fs.Arg(0), *keep, repo.PublishOptions{
		PrivKeyPath: *key,
		Passphrase:  *pass,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gc failed: %v\n", err)
		return 1
	}
	fmt.Printf("GC complete: removed %d old packages, %d stale by-hash files\n", rp, rh)
	return 0
}

func cmdKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "FlmpLinux Repo Signing Key", "Key identity name")
	email := fs.String("email", "repo@flmp.uk", "Key email")
	pubOut := fs.String("pub", "repo-public.asc", "Output public key path")
	secOut := fs.String("sec", "repo-private.asc", "Output private key path")
	_ = fs.Parse(args)

	pub, sec, fp, err := pgp.GenerateKeyPair(*name, "FMPM v2", *email)
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*pubOut, []byte(pub), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write pub: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*secOut, []byte(sec), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "write sec: %v\n", err)
		return 1
	}
	fmt.Printf("Generated OpenPGP keypair:\n  fingerprint: %s\n  public:      %s\n  private:     %s\n", fp, *pubOut, *secOut)
	return 0
}
