package main

import (
	"fmt"

	"github.com/W-Floyd/go-unbrick/internal/bootimg"
	"github.com/W-Floyd/go-unbrick/internal/infile"
)

// kernelReadCap bounds how much of a file is read to report on a kernel: more than
// any kernel image, less than a partition.
const kernelReadCap = 128 << 20

// reconKernel reports on a Linux kernel: an AArch64 Image, an ARM zImage, or (when
// forced by its name) a raw image, by its version banner. It prints nothing and
// returns false for a file with no banner and no kernel header.
func reconKernel(path string, forced bool) (bool, error) {
	f, err := infile.Stat(path)
	if err != nil {
		return false, err
	}
	if f.Size() > kernelReadCap {
		return false, nil
	}
	data, err := infile.ReadFile(path)
	if err != nil {
		return false, err
	}
	lines := bootimg.Describe(data)
	known := bootimg.IsZImage(data) || bootimg.IsAArch64Image(data)
	if !known {
		// No header: a kernel by its name (forced), or by what is in it.
		if _, ok := bootimg.FindBanner(data); !ok || !(forced || bootimg.IsRawKernel(data)) {
			return false, nil
		}
	}
	for _, l := range lines {
		fmt.Println("  " + l)
	}
	return true, nil
}
