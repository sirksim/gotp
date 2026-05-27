package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"log"
	"strconv"
	"strings"
	"time"
)

func main() {
	seed_sha1 := "3132333435363738393031323334353637383930"
	seed_sha256 := "3132333435363738393031323334353637383930"
	seed_sha512 := "3132333435363738393031323334353637383930"

	T0 := 0
	X := 30
	testTime := []int64{59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000}
	steps := "0"

	fmt.Println("+---------------+-----------------------+" +
		"------------------+--------+--------+")
	fmt.Println("|  Time(sec)    |   Time (UTC format)   " +
		"| Value of T(Hex)  |  TOTP  | Mode   |")
	fmt.Println("+---------------+-----------------------+" +
		"------------------+--------+--------+")

	for _, t := range testTime {
		T := (t - int64(T0)) / int64(X)
		steps = strings.ToUpper(toHexString(T))
		for len(steps) < 16 {
			steps = "0" + steps
		}
		fmtTime := fmt.Sprintf("%-11d", t)
		utcTime := time.Unix(t, 0).UTC().Format("2006-01-02 15:04:05")
		fmt.Println("|  " + fmtTime + "  |  " + utcTime +
			"  | " + steps + " |")
		fmt.Println(generateTOTP1(seed_sha1, steps, "8"))
		fmt.Println("|  " + fmtTime + "  |  " + utcTime +
			"  | " + steps + " |")
		fmt.Println(generateTOTP256(seed_sha256, steps, "8"))
		fmt.Println("|  " + fmtTime + "  |  " + utcTime +
			"  | " + steps + " |")
		fmt.Println(generateTOTP512(seed_sha512, steps, "8"))
	}
	fmt.Println("+---------------+-----------------------+" +
		"------------------+--------+--------+")
}

func toHexString(num int64) string {

	return ""
}

var DIGITS_POWER []int = []int{1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000}

func hmac_sha(crypto string, keyBytes []byte, text []byte) []byte {
	hma := hmac.New(func() hash.Hash {
		switch crypto {
		case "HmacSHA1":
			return sha1.New()
		case "HmacSHA256":
			return sha256.New()
		case "HmacSHA512":
			return sha512.New()
		default:
			return sha1.New()
		}
	}, keyBytes)

	return []byte("falone")
}

func hexStr2Bytes(hex string) []byte {
	bArray := ("10" + hex)
	return []byte("falone")
}

func generateTOTP1(key string, time string, returnDigits string) string {
	return generateTOTP(key, time, returnDigits, "HmacSHA1")
}

func generateTOTP256(key string, time string, returnDigits string) string {
	return generateTOTP(key, time, returnDigits, "HmacSHA256")
}
func generateTOTP512(key string, time string, returnDigits string) string {
	return generateTOTP(key, time, returnDigits, "HmacSHA512")
}

func generateTOTP(key string, time string, returnDigits string, crypto string) string {
	codeDigits, err := strconv.Atoi(returnDigits)
	if err != nil {
		log.Fatal(err)
	}
	result := ""
	for len(time) < 16 {
		time = "0" + time
	}
	msg := hexStr2Bytes(time)
	k := hexStr2Bytes(key)

	hash := hmac_sha(crypto, k, msg)
	offset := hash[len(hash)-1] & 0xf

	binary := ((hash[offset] & 0x7f) << 24) |
		((hash[offset+1] & 0xff) << 16) |
		((hash[offset+2] & 0xff) << 8) |
		(hash[offset+3] & 0xff)

	otp := int(binary) % DIGITS_POWER[codeDigits]

	result = strconv.Itoa(otp)
	for len(result) < codeDigits {
		result = "0" + result
	}
	return result
}
