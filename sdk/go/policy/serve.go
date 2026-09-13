// Copyright 2026, Pulumi Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"

	"github.com/pulumi/pulumi/sdk/v3/go/common/util/rpcutil"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"google.golang.org/grpc"
)

// serving is true while Run serves a policy pack. The engine reads a single port from the process's stdout, so a
// process can serve only one pack.
var serving atomic.Bool

// Main runs the policy pack and exits the process with status 1 if it fails. Call it from the pack's main function.
func Main(name string, args PolicyPackArgs) {
	if err := Run(context.Background(), name, args); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// Run validates the policy pack, starts the Analyzer gRPC server on a local port, writes the port to stdout for the
// Pulumi engine, and blocks until the server stops. Cancelling ctx stops the server after in-flight requests finish.
// Nothing else may write to stdout before the port.
func Run(ctx context.Context, name string, args PolicyPackArgs) error {
	a, err := newAnalyzer(name, args)
	if err != nil {
		return err
	}
	if !serving.CompareAndSwap(false, true) {
		return errors.New("a policy pack is already running in this process; only one policy pack may run per process")
	}
	defer serving.Store(false)
	return serve(ctx, a, os.Stdout)
}

func serve(ctx context.Context, a *analyzer, stdout io.Writer) error {
	// rpcutil stops the server gracefully when cancel receives true. It reads one true value, so later sends must
	// not block.
	cancel := make(chan bool, 1)
	stopServer := func() {
		select {
		case cancel <- true:
		default:
		}
	}
	stop := context.AfterFunc(ctx, stopServer)
	defer stop()

	handle, err := rpcutil.ServeWithOptions(rpcutil.ServeOptions{
		Cancel: cancel,
		Init: func(srv *grpc.Server) error {
			pulumirpc.RegisterAnalyzerServer(srv, a)
			return nil
		},
	})
	if err != nil {
		return fmt.Errorf("starting policy pack %q: %w", a.name, err)
	}
	if _, err := fmt.Fprintf(stdout, "%d\n", handle.Port); err != nil {
		// The engine cannot connect without the port, so stop the server instead of leaving it running.
		stopServer()
		<-handle.Done
		return fmt.Errorf("writing port for policy pack %q: %w", a.name, err)
	}
	return <-handle.Done
}
