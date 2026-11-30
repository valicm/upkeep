package containers

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// This file is the one place where the agent changes something through a runtime's API: the
// actions a machine allows in [actions] of its agent.toml. The collector above only reads.
// Docker and Podman both answer Docker's API, so one set of calls serves both.

// Labels a container's runtime or its tooling sets, which say how it was made and therefore
// how it is to be restarted or recreated.
const (
	// UnitLabel names the systemd unit that runs a Podman container (Quadlet, podman generate
	// systemd). Such a container is restarted through its unit, never behind its back.
	UnitLabel = "PODMAN_SYSTEMD_UNIT"

	composeProject = "com.docker.compose.project"
	composeDir     = "com.docker.compose.project.working_dir"
	composeFiles   = "com.docker.compose.project.config_files"
	composeService = "com.docker.compose.service"
)

// pullTimeout bounds pulling one image.
const pullTimeout = 15 * time.Minute

// Found is a container found by name.
type Found struct {
	ID     string
	Name   string
	Image  string // the reference it was created with
	Labels map[string]string
	Engine string // "podman" or "docker"
	Socket string
}

// Compose is how Docker Compose made a container, from its labels.
type Compose struct {
	Project string
	Dir     string
	Files   []string
	Service string
}

// Compose returns the Compose project of the container, if Compose made it.
func (f Found) Compose() (Compose, bool) {
	c := Compose{Project: f.Labels[composeProject], Dir: f.Labels[composeDir], Service: f.Labels[composeService]}
	for _, file := range strings.Split(f.Labels[composeFiles], ",") {
		if file = strings.TrimSpace(file); file != "" {
			c.Files = append(c.Files, file)
		}
	}
	return c, c.Project != "" && c.Dir != "" && c.Service != ""
}

// Unit is the systemd unit that runs the container, or "".
func (f Found) Unit() string { return f.Labels[UnitLabel] }

// Sockets are the runtime sockets to look in: the configured ones, or the usual places.
func Sockets(cfg Config) []string {
	if len(cfg.Sockets) > 0 {
		return cfg.Sockets
	}
	return usualSockets(os.Getenv("XDG_RUNTIME_DIR"), os.Getuid())
}

// Find looks for a container called name behind each socket in turn.
func Find(ctx context.Context, sockets []string, name string) (Found, error) {
	var errs []error
	for _, path := range sockets {
		if _, err := locate(path); err != nil {
			continue
		}
		c := dial(path)
		f, err := c.find(ctx, name)
		c.close()
		switch {
		case err == nil:
			f.Socket = path
			return f, nil
		case errors.Is(err, errNoSuchContainer):
		default:
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return Found{}, oneError(errs)
	}
	return Found{}, fmt.Errorf("no container called %s behind %s", name, strings.Join(sockets, ", "))
}

var errNoSuchContainer = errors.New("no such container")

func (c *client) find(ctx context.Context, name string) (Found, error) {
	e, err := c.ping(ctx)
	if err != nil {
		return Found{}, err
	}
	in, err := c.container(ctx, name)
	if isNotFound(err) {
		return Found{}, errNoSuchContainer
	}
	if err != nil {
		return Found{}, err
	}
	// Inspecting by name also matches an ID that starts with it; only the very name counts.
	if strings.TrimPrefix(in.Name, "/") != name {
		return Found{}, errNoSuchContainer
	}
	return Found{ID: in.ID, Name: name, Image: in.Config.Image, Labels: in.Config.Labels, Engine: e.name}, nil
}

// Restart restarts a container through the runtime, giving it ten seconds to stop.
func Restart(ctx context.Context, f Found) error {
	c := dial(f.Socket)
	defer c.close()
	_, err := c.post(ctx, "/containers/"+url.PathEscape(f.ID)+"/restart?t=10", requestTimeout+15*time.Second)
	if err != nil {
		return fmt.Errorf("restarting %s: %w", f.Name, err)
	}
	return nil
}

// Pull pulls image again, the way "docker pull" does, and returns the end of what the runtime
// said. The runtime streams its progress as JSON lines and puts a failure into one of them,
// with the request itself answered 200.
func Pull(ctx context.Context, socket, image string) (string, error) {
	repo, tag := splitReference(image)
	q := url.Values{"fromImage": {repo}}
	if tag != "" {
		q.Set("tag", tag)
	}
	c := dial(socket)
	defer c.close()
	body, err := c.post(ctx, "/images/create?"+q.Encode(), pullTimeout)
	if err != nil {
		return "", fmt.Errorf("pulling %s: %w", image, err)
	}
	var last string
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var line struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &line) != nil {
			continue
		}
		if line.Error != "" {
			return last, fmt.Errorf("pulling %s: %s", image, clip(line.Error, 300))
		}
		if line.Status != "" {
			last = line.Status
		}
	}
	return last, nil
}

// splitReference splits "registry/repo:tag" or "repo@sha256:..." into repository and tag. A
// digest stays with the repository: there is nothing newer to pull for it, and the runtime
// takes it that way.
func splitReference(ref string) (repo, tag string) {
	if strings.Contains(ref, "@") {
		return ref, ""
	}
	slash := strings.LastIndex(ref, "/")
	if colon := strings.LastIndex(ref, ":"); colon > slash {
		return ref[:colon], ref[colon+1:]
	}
	return ref, "latest"
}

// post makes one call that changes something, and returns what the runtime answered.
func (c *client) post(ctx context.Context, path string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost"+path, nil)
	if err != nil {
		return "", err
	}
	res, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return "", fmt.Errorf("reading the answer: %w", err)
	}
	if res.StatusCode >= 300 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &problem)
		return "", &statusError{code: res.StatusCode, message: clip(problem.Message, 200)}
	}
	return string(body), nil
}
