package main

import "errors"

// restart: on Windows the service manager starts the new executable (the service's recovery actions restart it on exit code 3).
func restart() error { return errors.New("restarted by the service manager") }
