// Build-time tool only. No signing material or client data in resources.
package main

import (
	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
	"log"
	"os"
	"regexp"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected output .syso")
	}
	fileVersion := sourceVersion()
	manifest, err := os.ReadFile("../DomSet.manifest")
	must(err)
	var resources winres.ResourceSet
	must(resources.Set(winres.RT_MANIFEST, winres.ID(1), 0, manifest))
	file, err := os.Open("../DomSet.ico")
	must(err)
	icon, err := winres.LoadICO(file)
	must(err)
	must(file.Close())
	must(resources.SetIcon(winres.ID(1), icon))
	var v version.Info
	const ru = 0x0419
	must(v.Set(ru, "FileDescription", "ДомСеть — модуль связи с роутерами"))
	must(v.Set(ru, "ProductName", "ДомСеть"))
	must(v.Set(ru, "OriginalFilename", "DomSetEngine.exe"))
	must(v.Set(ru, "InternalName", "DomSetEngine"))
	v.SetFileVersion(fileVersion)
	v.SetProductVersion(fileVersion)
	resources.SetVersionInfo(v)
	out, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	must(resources.WriteObject(out, winres.ArchAMD64))
	must(out.Close())
}

func sourceVersion() string {
	source, err := os.ReadFile("../DomSet.cs")
	must(err)
	ver := regexp.MustCompile(`AssemblyFileVersion\("([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"\)`).FindSubmatch(source)
	if len(ver) != 2 {
		log.Fatal("Missing version")
	}
	return string(ver[1])
}
