package relay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
)

func (c *Client) postJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Post(c.baseURL+path, "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("relay: status %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	return nil
}

// Register gives the relay a vault to hold.
func (c *Client) Register(reg vault.Registration) error { return c.postJSON("/vaults", reg) }

// PostVault adds a request, veto or hold to a vault.
func (c *Client) PostVault(id string, m release.Message) error {
	return c.postJSON("/vaults/"+id+"/messages", m)
}

// Vault asks the relay where a vault stands.
func (c *Client) Vault(id string) (VaultStatus, error) {
	var st VaultStatus
	resp, err := c.httpClient.Get(c.baseURL + "/vaults/" + id)
	if err != nil {
		return st, fmt.Errorf("relay: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return st, fmt.Errorf("relay: status %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st)
	return st, err
}
