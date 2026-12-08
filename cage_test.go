package evervault_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evervault/evervault-go"
	"github.com/evervault/evervault-go/attestation"
	"github.com/evervault/evervault-go/internal/testhelper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const cage = "synthetic-cage.app-f5f084041a7e.cage.evervault.com"

type CageEcho struct {
	ReqID string `json:"reqId"`
	Body  Body   `json:"body"`
}

type Body struct {
	Test    bool   `json:"test"`
	Message string `json:"message,omitempty"`
}

func (b Body) String() string {
	return fmt.Sprintf(`{"message":"%s","test":%t}`, b.Message, b.Test)
}

func makeTestClient(t *testing.T) (*evervault.Client, error) {
	t.Helper()

	appUUID := testhelper.LoadRequiredEnv(t, "EV_APP_UUID")
	if appUUID == "" {
		t.Skip("Skipping testing when no app uuid provided")
	}

	apiKey := testhelper.LoadRequiredEnv(t, "EV_ENCLAVE_API_KEY")
	if apiKey == "" {
		t.Skip("Skipping testing when no API key provided")
	}

	return evervault.MakeClient(appUUID, apiKey)
}

func buildCageRequest(t *testing.T, testCage string) *http.Request {
	t.Helper()

	ctx := context.Background()
	body := bytes.NewBufferString(`{"test": true}`)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("https://%s/echo", testCage), body)
	require.NoError(t, err)

	req.Close = true
	req.Header.Set("API-KEY", testhelper.LoadRequiredEnv(t, "EV_ENCLAVE_API_KEY"))
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")

	return req
}

func TestCageClient(t *testing.T) {
	t.Parallel()

	assert := assert.New(t)

	testClient, err := makeTestClient(t)
	require.NoError(t, err)

	expectedPCRs := attestation.PCRs{
		PCR0: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		PCR1: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		PCR2: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		PCR8: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}

	cageClient, err := testClient.CagesClient(cage, []attestation.PCRs{expectedPCRs})
	require.NoError(t, err)

	req := buildCageRequest(t, cage)

	t.Log("making request", cage)

	resp, err := doWithRetry(t, cageClient, req)
	require.NoError(t, err)

	defer func () {
		bodyCloseErr := resp.Body.Close()
		if bodyCloseErr != nil {
			log.Printf("Failed to close response body: %s", bodyCloseErr)
		}
	}()

	assert.Equal("200 OK", resp.Status)
	assert.Contains(resp.Header, "X-Evervault-Ctx")

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var jsonResp CageEcho
	err = json.Unmarshal(respBody, &jsonResp)
	require.NoError(t, err)

	assert.Equal(jsonResp.Body.Test, true)
}

func TestCagePartialPCR(t *testing.T) {
	t.Parallel()

	assert := assert.New(t)

	testClient, err := makeTestClient(t)
	require.NoError(t, err)

	expectedPCRs := attestation.PCRs{
		PCR8: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}

	cageClient, err := testClient.CagesClient(cage, []attestation.PCRs{expectedPCRs})
	require.NoError(t, err)

	req := buildCageRequest(t, cage)

	t.Log("making request", cage)

	resp, err := doWithRetry(t, cageClient, req)
	require.NoError(t, err)

	defer func () {
		bodyCloseErr := resp.Body.Close()
		if bodyCloseErr != nil {
			log.Printf("Failed to close response body: %s", bodyCloseErr)
		}
	}()

	assert.Equal("200 OK", resp.Status)
	assert.Contains(resp.Header, "X-Evervault-Ctx")

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var jsonResp CageEcho
	err = json.Unmarshal(respBody, &jsonResp)
	require.NoError(t, err)

	assert.Equal(jsonResp.Body.Test, true)
}

func GetPCRData() ([]attestation.PCRs, error) {
	var pcrs []attestation.PCRs
	expectedPCRs := attestation.PCRs{
		PCR0: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		PCR8: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}
	pcrs = append(pcrs, expectedPCRs)
	return pcrs, nil
}

func GetInvalidPCRData() ([]attestation.PCRs, error) {
	var pcrs []attestation.PCRs
	expectedPCRs := attestation.PCRs{
		PCR0: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		PCR8: "INVALID00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}
	pcrs = append(pcrs, expectedPCRs)
	return pcrs, nil
}

func TestCagePartialPCRProvider(t *testing.T) {
	t.Parallel()

	assert := assert.New(t)

	testClient, err := makeTestClient(t)
	require.NoError(t, err)

	cageClient, err := testClient.CagesClientWithProvider(cage, GetPCRData)
	require.NoError(t, err)

	req := buildCageRequest(t, cage)

	t.Log("making request", cage)

	resp, err := doWithRetry(t, cageClient, req)
	require.NoError(t, err)

	defer func () {
		bodyCloseErr := resp.Body.Close()
		if bodyCloseErr != nil {
			log.Printf("Failed to close response body: %s", bodyCloseErr)
		}
	}()

	assert.Equal("200 OK", resp.Status)
	assert.Contains(resp.Header, "X-Evervault-Ctx")

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var jsonResp CageEcho
	err = json.Unmarshal(respBody, &jsonResp)
	require.NoError(t, err)

	assert.Equal(jsonResp.Body.Test, true)
}

func TestCageFailsOnPartialIncorrectPCRProvider(t *testing.T) {
	t.Parallel()

	assert := assert.New(t)

	testClient, err := makeTestClient(t)
	require.NoError(t, err)

	cageClient, err := testClient.CagesClientWithProvider(cage, GetInvalidPCRData)
	require.NoError(t, err)

	req := buildCageRequest(t, cage)

	t.Log("making request", cage)

	resp, err := doWithRetry(t, cageClient, req)
	if resp != nil {
		bodyCloseErr := resp.Body.Close()
		if bodyCloseErr != nil {
			log.Printf("Failed to close response body: %s", bodyCloseErr)
		}
	}

	assert.ErrorIs(err, evervault.ErrAttestionFailure)
}

func TestCageFailsOnPartialIncorrectPCR(t *testing.T) {
	t.Parallel()

	assert := assert.New(t)

	testClient, err := makeTestClient(t)
	require.NoError(t, err)

	expectedPCRs := attestation.PCRs{
		PCR0: "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
		PCR8: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}

	cageClient, err := testClient.CagesClient(cage, []attestation.PCRs{expectedPCRs})
	require.NoError(t, err)

	req := buildCageRequest(t, cage)

	t.Log("making request", cage)

	resp, err := doWithRetry(t, cageClient, req)
	if resp != nil {
		bodyCloseErr := resp.Body.Close()
		if bodyCloseErr != nil {
			log.Printf("Failed to close response body: %s", bodyCloseErr)
		}
	}

	assert.ErrorIs(err, evervault.ErrAttestionFailure)
}

func TestCageRequiresPCR(t *testing.T) {
	t.Parallel()

	assert := assert.New(t)

	testClient, err := makeTestClient(t)
	require.NoError(t, err)

	_, err = testClient.CagesClient(cage, []attestation.PCRs{})
	assert.ErrorIs(err, evervault.ErrNoPCRs)
}

// doWithRetry retries requests that fail during the TLS handshake. The shared
// synthetic cage sometimes drops connections with EOF when many CI jobs hit it
// at once. Attestation errors are returned straight away.
func doWithRetry(t *testing.T, client *http.Client, req *http.Request) (*http.Response, error) {
	t.Helper()

	const attempts = 3

	var (
		resp *http.Response
		err  error
	)

	for attempt := 1; attempt <= attempts; attempt++ {
		resp, err = client.Do(req)
		if err == nil || !strings.Contains(err.Error(), "error connecting to cage") || attempt == attempts {
			return resp, err
		}

		t.Logf("attempt %d failed, retrying: %s", attempt, err)
		time.Sleep(time.Duration(attempt) * time.Second)

		body, bodyErr := req.GetBody()
		require.NoError(t, bodyErr)

		req.Body = body
	}

	return resp, err
}
