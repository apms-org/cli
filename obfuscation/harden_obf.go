package main

import (
	"fmt"
	"math/bits"
)

var key = []byte("AaravMalooAPMSecureCloudSync2025!") // 33 bytes

func harden(data []byte) []byte {
	res := make([]byte, len(data))
	for i, v := range data {

		val := (v ^ byte(i) ^ key[i%len(key)])
		res[i] = bits.RotateLeft8(val, 3) + 13
	}
	return res
}

func decodeOld(data []byte) []byte {
	res := make([]byte, len(data))
	for i, v := range data {
		res[i] = v ^ 0xAA
	}
	return res
}

func main() {

	host := decodeOld([]byte{0xd9, 0xc7, 0xde, 0xda, 0x84, 0xcd, 0xc7, 0xcb, 0xc3, 0xc6, 0x84, 0xc9, 0xc5, 0xc7})
	user := decodeOld([]byte{0xcb, 0xcb, 0xd8, 0xcb, 0xdc, 0xc7, 0xcb, 0xc6, 0xc5, 0xc5, 0x9a, 0x9c, 0xea, 0xcd, 0xc7, 0xcb, 0xc3, 0xc6, 0x84, 0xc9, 0xc5, 0xc7})
	pass := decodeOld([]byte{0xc3, 0xd8, 0xd3, 0xd8, 0x8a, 0xc5, 0xc7, 0xc6, 0xdc, 0x8a, 0xc2, 0xde, 0xdb, 0xcc, 0x8a, 0xda, 0xd8, 0xc2, 0xdb})

	printArray("host", host)
	printArray("user", user)
	printArray("pass", pass)
}

func printArray(name string, data []byte) {
	fmt.Printf("%s hardened: []byte{", name)
	h := harden(data)
	for i, v := range h {
		if i > 0 {
			fmt.Print(", ")
		}
		fmt.Printf("%d", v)
	}
	fmt.Println("}")
}
