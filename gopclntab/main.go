// gopclntab: recover Go function names from a PE using only the standard library.
// It scans every section for a pclntab header (also with a modified magic),
// parses it with debug/gosym and reads build info with debug/buildinfo.
// Output JSON is compatible with goresym_import_bn.py (UserFunctions/StdFunctions).
//
// Usage: gopclntab <sample> > out.json      (diagnostics go to stderr)
package main

import (
	"bytes"
	"debug/buildinfo"
	"debug/gosym"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Func struct {
	Start       uint64 `json:"Start"`
	End         uint64 `json:"End"`
	FullName    string `json:"FullName"`
	PackageName string `json:"PackageName"`
}

type Dep struct {
	Path    string `json:"Path"`
	Version string `json:"Version"`
}

type Output struct {
	Tool          string            `json:"Tool"`
	PclntabVA     string            `json:"PclntabVA"`
	PclntabMagic  string            `json:"PclntabMagic"`
	MagicPatched  bool              `json:"MagicPatched"`
	BuildInfo     map[string]any    `json:"BuildInfo"`
	Sections      []map[string]any  `json:"Sections"`
	UserFunctions []Func            `json:"UserFunctions"`
	StdFunctions  []Func            `json:"StdFunctions"`
	Notes         []string          `json:"Notes"`
}

var knownMagics = map[uint32]string{
	0xfffffffb: "go1.2",
	0xfffffffa: "go1.16",
	0xfffffff0: "go1.18",
	0xfffffff1: "go1.20+",
}

func logf(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }

// A pclntab header (amd64): magic(4) pad(2)=0 minLC(1)=1 ptrSize(1)=8.
// We match bytes 4..7 = 00 00 01 08 and accept any magic, flagging unknown ones.
func candidates(data []byte) []int {
	var out []int
	sig := []byte{0x00, 0x00, 0x01, 0x08}
	for i := 4; i+4 <= len(data); {
		j := bytes.Index(data[i:], sig)
		if j < 0 {
			break
		}
		off := i + j - 4
		if off >= 0 {
			out = append(out, off)
		}
		i = i + j + 1
	}
	return out
}

func isStd(pkg string) bool {
	if pkg == "" {
		return true
	}
	first := strings.SplitN(pkg, "/", 2)[0]
	if strings.HasPrefix(pkg, "type:") || strings.HasPrefix(pkg, "go:") {
		return true
	}
	return !strings.Contains(first, ".") && first != "main"
}

// sane checks the Go 1.18+/1.20 header layout before handing it to debug/gosym,
// so random byte matches do not trigger huge allocations:
// magic(4) pad(2) minLC(1) ptrSize(1) nfunc(8) nfiles(8) textStart(8)
// funcnameOffset(8) cuOffset(8) filetabOffset(8) pctabOffset(8) pclnOffset(8)
func sane(tab []byte, magic uint32) bool {
	if len(tab) < 72 {
		return false
	}
	u := func(i int) uint64 { return binary.LittleEndian.Uint64(tab[8+i*8:]) }
	nfunc, nfiles := u(0), u(1)
	if nfunc == 0 || nfunc > 500000 || nfiles > 200000 {
		return false
	}
	if magic == 0xfffffffa || magic == 0xfffffffb {
		return true // older layouts: just the nfunc bound
	}
	prev := uint64(0)
	for i := 3; i <= 7; i++ { // funcname, cu, filetab, pctab, pcln offsets
		off := u(i)
		if off < 72 || off >= uint64(len(tab)) || off < prev {
			return false
		}
		prev = off
	}
	return true
}

func tryParse(tab []byte, textStart uint64) (t *gosym.Table, err error) {
	defer func() {
		if r := recover(); r != nil {
			t, err = nil, fmt.Errorf("parse panic: %v", r)
		}
	}()
	lt := gosym.NewLineTable(tab, textStart)
	t, err = gosym.NewTable(nil, lt)
	if err != nil {
		return nil, err
	}
	if len(t.Funcs) < 100 {
		return nil, fmt.Errorf("only %d funcs", len(t.Funcs))
	}
	return t, nil
}

func main() {
	if len(os.Args) != 2 {
		logf("usage: gopclntab <sample> > out.json")
		os.Exit(2)
	}
	path := os.Args[1]
	f, err := pe.Open(path)
	if err != nil {
		logf("pe.Open: %v", err)
		os.Exit(1)
	}
	defer f.Close()

	var imageBase uint64
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		imageBase = oh.ImageBase
	case *pe.OptionalHeader32:
		imageBase = uint64(oh.ImageBase)
	}

	out := Output{Tool: "gopclntab (stdlib debug/gosym)", BuildInfo: map[string]any{}}

	var textStart uint64
	for _, s := range f.Sections {
		out.Sections = append(out.Sections, map[string]any{
			"Name": s.Name, "VA": fmt.Sprintf("0x%x", imageBase+uint64(s.VirtualAddress)),
			"VirtualSize": s.VirtualSize, "RawSize": s.Size,
		})
		if s.Name == ".text" {
			textStart = imageBase + uint64(s.VirtualAddress)
		}
	}

	if bi, err := buildinfo.ReadFile(path); err == nil {
		out.BuildInfo["GoVersion"] = bi.GoVersion
		out.BuildInfo["Main"] = map[string]string{"Path": bi.Main.Path, "Version": bi.Main.Version}
		var deps []Dep
		for _, d := range bi.Deps {
			deps = append(deps, Dep{d.Path, d.Version})
		}
		out.BuildInfo["Deps"] = deps
		var settings []string
		for _, s := range bi.Settings {
			settings = append(settings, s.Key+"="+s.Value)
		}
		out.BuildInfo["Settings"] = settings
		logf("[+] buildinfo: %s, main=%s, %d deps", bi.GoVersion, bi.Main.Path, len(bi.Deps))
	} else {
		out.Notes = append(out.Notes, "buildinfo not readable: "+err.Error())
		logf("[-] buildinfo: %v", err)
	}

	var table *gosym.Table
	for _, s := range f.Sections {
		data, err := s.Data()
		if err != nil || len(data) == 0 {
			continue
		}
		for _, off := range candidates(data) {
			magic := binary.LittleEndian.Uint32(data[off:])
			va := imageBase + uint64(s.VirtualAddress) + uint64(off)
			name, known := knownMagics[magic]
			tab := data[off:]
			patched := false
			if !known {
				// Only consider unknown magics that look like 0xfffffffX (stomped/new variant).
				if magic&0xfffffff0 != 0xfffffff0 && magic != 0 {
					continue
				}
				cp := make([]byte, len(tab))
				copy(cp, tab)
				binary.LittleEndian.PutUint32(cp, 0xfffffff1)
				tab, patched, name = cp, true, "unknown"
			}
			if !sane(tab, binary.LittleEndian.Uint32(tab)) {
				continue
			}
			t, err := tryParse(tab, textStart)
			if err != nil {
				logf("[-] candidate 0x%x in %s magic=0x%08x (%s): %v", va, s.Name, magic, name, err)
				continue
			}
			logf("[+] pclntab at 0x%x in %s, magic=0x%08x (%s), patched=%v, %d funcs",
				va, s.Name, magic, name, patched, len(t.Funcs))
			out.PclntabVA = fmt.Sprintf("0x%x", va)
			out.PclntabMagic = fmt.Sprintf("0x%08x", magic)
			out.MagicPatched = patched
			if patched {
				out.Notes = append(out.Notes, "pclntab magic was not a known value; parsed after patching it to 0xfffffff1")
			}
			table = t
			break
		}
		if table != nil {
			break
		}
	}

	if table == nil {
		out.Notes = append(out.Notes, "no parsable pclntab found")
		logf("[-] no parsable pclntab found")
	} else {
		for _, fn := range table.Funcs {
			pkg := fn.PackageName()
			item := Func{Start: fn.Entry, End: fn.End, FullName: fn.Name, PackageName: pkg}
			if isStd(pkg) {
				out.StdFunctions = append(out.StdFunctions, item)
			} else {
				out.UserFunctions = append(out.UserFunctions, item)
			}
		}
		sort.Slice(out.UserFunctions, func(i, j int) bool { return out.UserFunctions[i].Start < out.UserFunctions[j].Start })
		logf("[+] user funcs: %d, std funcs: %d", len(out.UserFunctions), len(out.StdFunctions))
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		logf("json: %v", err)
		os.Exit(1)
	}
}
