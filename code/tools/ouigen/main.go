// Command ouigen converts the Wireshark "manuf" database into the compact,
// gzip-compressed vendor table embedded into alleria (oui.txt.gz).
//
// Usage:
//
//	curl -o manuf https://www.wireshark.org/download/automated/data/manuf
//	go run ./tools/ouigen manuf oui.txt.gz
package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: ouigen <manuf> <out.txt.gz>")
		os.Exit(2)
	}
	in, err := os.Open(os.Args[1])
	if err != nil {
		fail(err)
	}
	defer in.Close()

	var lines []string
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 2 {
			continue
		}
		key := strings.TrimSpace(f[0])
		name := strings.TrimSpace(f[1])
		if len(f) >= 3 && strings.TrimSpace(f[2]) != "" {
			name = strings.TrimSpace(f[2])
		}
		bits := 24
		if i := strings.IndexByte(key, '/'); i >= 0 {
			fmt.Sscanf(key[i+1:], "%d", &bits)
			key = key[:i]
		}
		hex := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(key))
		nibbles := bits / 4
		if nibbles > len(hex) || (nibbles != 6 && nibbles != 7 && nibbles != 9) {
			continue
		}
		name = strings.Join(strings.Fields(name), " ")
		if r := []rune(name); len(r) > 40 {
			name = strings.TrimSpace(string(r[:40]))
		}
		lines = append(lines, hex[:nibbles]+"\t"+name)
	}
	if err := sc.Err(); err != nil {
		fail(err)
	}
	sort.Strings(lines)

	out, err := os.Create(os.Args[2])
	if err != nil {
		fail(err)
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	for _, l := range lines {
		fmt.Fprintln(zw, l)
	}
	if err := zw.Close(); err != nil {
		fail(err)
	}
	if err := out.Close(); err != nil {
		fail(err)
	}
	fmt.Printf("wrote %d entries to %s\n", len(lines), os.Args[2])
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
