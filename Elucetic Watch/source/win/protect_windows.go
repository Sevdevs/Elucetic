package win

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	crypt32   = syscall.NewLazyDLL("crypt32.dll")
	protect   = crypt32.NewProc("CryptProtectData")
	unprotect = crypt32.NewProc("CryptUnprotectData")
	localFree = syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree")
)

type blob struct {
	n uint32
	p *byte
}

func crypt(f *syscall.LazyProc, b []byte, flags uintptr) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("nothing to encrypt")
	}
	in, out := blob{uint32(len(b)), &b[0]}, blob{}
	const noQuestions = 1 // CRYPTPROTECT_UI_FORBIDDEN
	if r, _, err := f.Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, noQuestions|flags, uintptr(unsafe.Pointer(&out))); r == 0 {
		return nil, err
	}
	defer localFree.Call(uintptr(unsafe.Pointer(out.p)))
	return append([]byte(nil), unsafe.Slice(out.p, out.n)...), nil
}

// Protect encrypts something so that only this Windows user on this PC can open it.
func Protect(b []byte) ([]byte, error)   { return crypt(protect, b, 0) }
func Unprotect(b []byte) ([]byte, error) { return crypt(unprotect, b, 0) }

// ProtectPC encrypts something so that it only opens on this PC, for whoever can read it.
func ProtectPC(b []byte) ([]byte, error) { return crypt(protect, b, 4) } // CRYPTPROTECT_LOCAL_MACHINE
