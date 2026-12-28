module github.com/W-Floyd/go-unbrick/spike/reassemble

go 1.27.4

godebug x509negativeserial=1

replace (
	github.com/W-Floyd/go-reassemble => ../../../go-reassemble
	github.com/W-Floyd/go-unbrick => ../..
)

require (
	github.com/W-Floyd/go-rankflate v0.0.0-20261223032618-4861958d84eb
	github.com/W-Floyd/go-reassemble v0.0.0-00010101000000-000000000000
	github.com/W-Floyd/go-unbrick v0.0.0-00010101000000-000000000000
)

require (
	github.com/W-Floyd/dextk v0.3.1-0.20261109223850-3fd3db2934e1 // indirect
	github.com/W-Floyd/erofs v0.8.1-0.20261012162035-00032a399f76 // indirect
	github.com/W-Floyd/go-ext4 v0.0.0-20261222182404-41fa325062de // indirect
	github.com/W-Floyd/go-lzo v0.0.0-20261228211025-310fd398780c // indirect
	github.com/W-Floyd/go-rapidgzip v0.0.0-20261222155557-ce0d7be6c366 // indirect
	github.com/andybalholm/brotli v1.2.6 // indirect
	github.com/bodgit/plumbing v1.3.0 // indirect
	github.com/bodgit/sevenzip v1.6.5 // indirect
	github.com/bodgit/windows v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/diskfs/go-diskfs v1.9.4 // indirect
	github.com/dsoprea/go-logging v0.0.0-20200710184922-b02d349568dd // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/elliotwutingfeng/asciiset v1.0.0 // indirect
	github.com/go-errors/errors v1.5.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hashicorp/golang-lru/v2 v2.0.7 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/klauspost/compress v1.21.0 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/pierrec/lz4/v4 v4.1.33 // indirect
	github.com/pkg/sftp v1.13.12 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/spf13/cobra v1.10.2 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	github.com/stangelandcl/ppmd v0.1.1 // indirect
	github.com/ulikunitz/xz v0.5.17 // indirect
	github.com/zeebo/blake3 v0.3.0 // indirect
	go.yaml.in/yaml/v4 v4.0.0-rc.6 // indirect
	go4.org v0.0.0-20261019143151-5b882263cdaf // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	lukechampine.com/blake3 v1.5.3 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
	modernc.org/sqlite v1.64.0 // indirect
)
