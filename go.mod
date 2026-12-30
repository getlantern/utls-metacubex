module github.com/metacubex/utls

go 1.22

retract (
	v1.4.1 // #218
	v1.4.0 // #218 panic on saveSessionTicket
)

require (
	github.com/andybalholm/brotli v1.2.7
	github.com/klauspost/compress v1.17.9 // lastest version compatible with golang1.20
	golang.org/x/crypto v0.33.0 // lastest version compatible with golang1.20
	golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e // lastest version compatible with golang1.20
)

require golang.org/x/sys v0.30.0 // indirect
