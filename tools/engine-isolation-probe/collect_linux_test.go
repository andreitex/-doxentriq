package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestBoundedObservationRejectsLinkedAndSpecialFiles(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readBounded(file, 3); err != nil || string(raw) != "abc" {
		t.Fatalf("regular observation refused: %v", err)
	}
	if _, err := readBounded(file, 2); err == nil {
		t.Fatal("oversized observation accepted")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(link, 3); err == nil {
		t.Fatal("linked observation accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(fifo, 3); err == nil {
		t.Fatal("FIFO accepted")
	}
	if _, err := readBounded(root, 3); err == nil {
		t.Fatal("directory accepted")
	}
}

func TestOrdinaryTestProcessCannotCollectHostEvidence(t *testing.T) {
	a, o, err := collect()
	if err == nil || a.Operation != "" || len(o.Namespaces) != 0 || o.Root.Inode != 0 {
		t.Fatal("ordinary process reached fixture observation")
	}
}
