package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const svcName = "guard-node"

type handler struct{ run func(ctxT) int }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- h.run(ctx) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case code := <-done:
			cancel()
			// Non-zero (3 = updated): the recovery actions restart the service, now with the new executable.
			return false, uint32(code)
		}
	}
}

// runAsService: started by the service control manager → run under it, logging to <state>\guard-node.log.
func runAsService(run func(ctxT) int) bool {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false
	}
	if f, err := os.OpenFile(filepath.Join(cfg.StateDir, "guard-node.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		os.Stdout, os.Stderr = f, f
	}
	_ = svc.Run(svcName, handler{run})
	return true
}

// install: a Windows service (LocalSystem, automatic start, restarted on exit) with its settings in the service's
// Environment value.
func install(args []string) error {
	m, err := mgr.Connect()
	if err != nil {
		return errors.New("run it from an elevated PowerShell (Run as administrator)")
	}
	defer m.Disconnect()
	if s, err := m.OpenService(svcName); err == nil {
		_, _ = s.Control(svc.Stop)
		time.Sleep(2 * time.Second)
		_ = s.Delete()
		s.Close()
		time.Sleep(time.Second)
	}
	bin, err := installBinary(cfg.StateDir)
	if err != nil {
		return err
	}
	s, err := m.CreateService(svcName, bin, mgr.Config{DisplayName: "Guard scanner node", Description: "vAll Guard scanner node (guard.vall.fyi)", StartType: mgr.StartAutomatic}, "run")
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 10 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+svcName, registry.SET_VALUE)
	if err != nil {
		return err
	}
	var envs []string
	for _, kv := range serviceEnv(!hasFlag(args, "--no-autoupdate")) {
		envs = append(envs, kv[0]+"="+kv[1])
	}
	err = k.SetStringsValue("Environment", envs)
	k.Close()
	if err != nil {
		return err
	}
	if err := s.Start("run"); err != nil {
		return err
	}
	fmt.Printf("guard-node is installed and running (Windows service guard-node, state in %s).\nLog: %s\n", cfg.StateDir, filepath.Join(cfg.StateDir, "guard-node.log"))
	return nil
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return errors.New("run it from an elevated PowerShell (Run as administrator)")
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return errors.New("the guard-node service isn't installed")
	}
	_, _ = s.Control(svc.Stop)
	err = s.Delete()
	s.Close()
	fmt.Printf("guard-node removed. Its credential stays in %s.\n", cfg.StateDir)
	return err
}
