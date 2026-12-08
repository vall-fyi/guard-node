//go:build !linux

package main

func fileCapNetRaw(string) bool { return false }
