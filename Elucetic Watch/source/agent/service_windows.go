package main

// The agent as a Windows service: how Windows starts and stops it.

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const serviceName = "EluceticAgent"

var (
	advapi     = syscall.NewLazyDLL("advapi32.dll")
	dispatcher = advapi.NewProc("StartServiceCtrlDispatcherW")
	register   = advapi.NewProc("RegisterServiceCtrlHandlerExW")
	setStatus  = advapi.NewProc("SetServiceStatus")
)

const (
	svcStopped      = 1
	svcStartPending = 2
	svcStopPending  = 3
	svcRunning      = 4
	notAService     = syscall.Errno(1063)
)

type status struct{ Type, State, Accepts, Exit, OwnExit, Check, Wait uint32 }

type service struct {
	name   string
	work   func(context.Context) error
	mu     sync.Mutex
	handle uintptr
	cancel context.CancelFunc
}

var svc service

func (s *service) tell(state, exit uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := status{Type: 0x10, State: state, Exit: exit} // a program with one service
	switch state {
	case svcRunning:
		st.Accepts = 1 | 4 // stop, shutdown
	case svcStartPending, svcStopPending:
		st.Wait = 10000
	}
	_, _, _ = setStatus.Call(s.handle, uintptr(unsafe.Pointer(&st)))
}

func onControl(code, _, _, _ uintptr) uintptr {
	switch code {
	case 1, 5: // stop, shutdown
		svc.tell(svcStopPending, 0)
		svc.cancel()
		return 0
	case 4: // are you there?
		return 0
	}
	return 120 // not known here
}

func serviceMain(_, _ uintptr) uintptr {
	name, _ := syscall.UTF16PtrFromString(svc.name)
	ctx, cancel := context.WithCancel(context.Background())
	svc.cancel = cancel
	h, _, _ := register.Call(uintptr(unsafe.Pointer(name)), syscall.NewCallback(onControl), 0)
	if h == 0 {
		return 0
	}
	svc.handle = h
	svc.tell(svcRunning, 0)
	exit := uint32(0)
	if err := svc.work(ctx); err != nil {
		say(err)
		exit = 1 // Windows then starts it again
	}
	svc.tell(svcStopped, exit)
	return 0
}

// asService runs until Windows stops it. ok is false when Windows didn't start this program as a service.
func asService(config string) (ok bool, err error) {
	logTo(filepath.Join(filepath.Dir(config), "agent.log"))
	return dispatch(serviceName, func(ctx context.Context) error { return run(ctx, config) })
}

// asUpdate is the same for the part that installs an update. Its log is where only administrators write.
func asUpdate() (ok bool, err error) {
	logTo(filepath.Join(home(), "update.log"))
	return dispatch(updateService, func(context.Context) error { return applyUpdate() })
}

func dispatch(service string, work func(context.Context) error) (ok bool, err error) {
	svc.name, svc.work = service, work
	name, _ := syscall.UTF16PtrFromString(service)
	table := [2]struct{ name, main uintptr }{{uintptr(unsafe.Pointer(name)), syscall.NewCallback(serviceMain)}}
	if r, _, err := dispatcher.Call(uintptr(unsafe.Pointer(&table[0]))); r == 0 {
		return !errors.Is(err, notAService), err
	}
	runtime.KeepAlive(name)
	return true, nil
}
