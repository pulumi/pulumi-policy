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
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestServe_WritesPortServesAnalyzerAndStopsOnCancel(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		Description:      "Rule.",
		EnforcementLevel: EnforcementLevelMandatory,
		ValidateResource: reporting("violation"),
	}}})
	stdoutReader, stdoutWriter := io.Pipe()
	serveCtx, stopServing := context.WithCancel(context.Background())
	defer stopServing()
	done := make(chan error, 1)
	go func() { done <- serve(serveCtx, a, stdoutWriter) }()

	line, err := bufio.NewReader(stdoutReader).ReadString('\n')
	require.NoError(t, err)
	port, err := strconv.Atoi(strings.TrimSuffix(line, "\n"))
	require.NoError(t, err)

	conn, err := grpc.NewClient(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	client := pulumirpc.NewAnalyzerClient(conn)
	ctx, cancelCtx := context.WithTimeout(context.Background(), time.Minute)
	defer cancelCtx()

	_, err = client.Handshake(ctx, &pulumirpc.AnalyzerHandshakeRequest{EngineAddress: "127.0.0.1:1"})
	require.NoError(t, err)
	info, err := client.GetAnalyzerInfo(ctx, &emptypb.Empty{})
	require.NoError(t, err)
	assert.Equal(t, testPackName, info.GetName())
	resp, err := client.Analyze(ctx, analyzeRequest(t, testStringType, "res", props(map[string]property.Value{
		"length": property.New(5.0),
	})))
	require.NoError(t, err)
	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, "Rule.\nviolation", resp.GetDiagnostics()[0].GetMessage())
	_, err = client.Cancel(ctx, &emptypb.Empty{})
	require.NoError(t, err)

	stopServing()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("server did not stop after its context was cancelled")
	}
}

func TestRun_InvalidPack_ReturnsErrorWithoutServing(t *testing.T) {
	t.Parallel()

	err := Run(context.Background(), "invalid name", PolicyPackArgs{})

	assert.ErrorContains(t, err, `invalid policy pack name "invalid name"`)
}

//nolint:paralleltest // Mutates the process-wide serving flag.
func TestRun_PackAlreadyRunning_ReturnsError(t *testing.T) {
	require.True(t, serving.CompareAndSwap(false, true))
	t.Cleanup(func() { serving.Store(false) })

	err := Run(context.Background(), "second-pack", PolicyPackArgs{})

	assert.ErrorContains(t, err, "a policy pack is already running in this process")
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

func TestServe_PortWriteFails_StopsServerAndReturnsError(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{})

	err := serve(context.Background(), a, failingWriter{})

	assert.ErrorContains(t, err, "writing port for policy pack \"test-pack\": stdout closed")
}
