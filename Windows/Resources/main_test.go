package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/xml"
	"fmt"
	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
	"image/png"
	"io"
	"os"
	"strings"
	"testing"
)

func TestWindowsArchive(t *testing.T) {
	path := os.Getenv("DOMSET_WINDOWS_ARCHIVE")
	if path == "" {
		t.Skip("Set DOMSET_WINDOWS_ARCHIVE to check the release ZIP")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	if len(z.File) != 4 {
		t.Fatal("unexpected member count")
	}
	read := func(name string) []byte {
		f, e := z.Open(name)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		data, e := io.ReadAll(f)
		if e != nil {
			t.Fatal(e)
		}
		return data
	}
	gui, engine := read("DomSet.exe"), read("DomSetEngine.exe")
	read("DomSet.exe.config")
	read("NOTICE.txt")
	hash := fmt.Sprintf("%X", sha256.Sum256(engine))
	if !bytes.Contains(gui, []byte(strings.Join(strings.Split(hash, ""), "\x00"))) {
		t.Fatal("engine digest mismatch")
	}
	for file, data := range map[string][]byte{"DomSet.exe": gui, "DomSetEngine.exe": engine} {
		parsed, e := pe.NewFile(bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		h, ok := parsed.OptionalHeader.(*pe.OptionalHeader64)
		if !ok || parsed.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || h.DllCharacteristics&0x140 != 0x140 {
			t.Fatal(file, "x64, NX or ASLR missing")
		}
		resources, e := winres.LoadFromEXE(bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		sizes := map[int]bool{}
		var manifest, group, meta int
		resources.Walk(func(kind, id winres.Identifier, lang uint16, payload []byte) bool {
			switch kind {
			case winres.RT_ICON:
				im, err := png.Decode(bytes.NewReader(payload))
				if err != nil || im.Bounds().Dx() != im.Bounds().Dy() {
					t.Fatal(file, "invalid icon", err)
				}
				sizes[im.Bounds().Dx()] = true
			case winres.RT_GROUP_ICON:
				if _, err := resources.GetIconTranslation(id, lang); err != nil {
					t.Fatal(err)
				}
				group++
			case winres.RT_MANIFEST:
				var m struct {
					Level struct {
						Rights string `xml:"level,attr"`
						UI     string `xml:"uiAccess,attr"`
					} `xml:"trustInfo>security>requestedPrivileges>requestedExecutionLevel"`
				}
				if err := xml.Unmarshal(payload, &m); err != nil || id != winres.ID(1) || m.Level.Rights != "asInvoker" || m.Level.UI != "false" {
					t.Fatal(file, "invalid execution level", err)
				}
				manifest++
			case winres.RT_VERSION:
				vi, err := version.FromBytes(payload)
				if err != nil {
					t.Fatal(err)
				}
				v := vi.FileVersion
				if fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3]) != sourceVersion() {
					t.Fatal(file, "unexpected version", v)
				}
				meta++
			}
			return true
		})
		if manifest != 1 || meta != 1 || group != 1 || len(sizes) != 9 {
			t.Fatal(file, manifest, meta, group, len(sizes))
		}
		for _, n := range []int{16, 20, 24, 32, 40, 48, 64, 128, 256} {
			if !sizes[n] {
				t.Fatal(file, "missing size", n)
			}
		}
		t.Log(file, sourceVersion(), "asInvoker, icon, ASLR, NX, certificate table present:", h.DataDirectory[4].Size != 0)
	}
}
