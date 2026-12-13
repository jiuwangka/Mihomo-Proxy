package mihomo

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// ProcessStatus describes the health of the managed or external Mihomo instance.
type ProcessStatus struct {
	Managed    bool     `json:"managed"`
	Running    bool     `json:"running"`
	PID        int      `json:"pid"`
	Restarts   int      `json:"restarts"`
	Version    string   `json:"version,omitempty"`
	BinaryPath string   `json:"binary_path,omitempty"`
	LastError  string   `json:"last_error,omitempty"`
	RecentLogs []string `json:"recent_logs,omitempty"`
}

// Supervisor runs and auto-restarts a local Mihomo binary as a managed child process.
type Supervisor struct {
	binPath    string
	configDir  string
	configFile string
	client     *Client
	managed    bool
	logger     *slog.Logger

	mu         sync.Mutex
	cmd        *exec.Cmd
	running    bool
	pid        int
	restarts   int
	lastErr    string
	recentLogs []string
	cancel     context.CancelFunc
	done       chan struct{}
	restartCh  chan struct{}
}

func NewSupervisor(managed bool, binPath, configDir, configFile string, client *Client, logger *slog.Logger) *Supervisor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Supervisor{
		binPath:    binPath,
		configDir:  configDir,
		configFile: configFile,
		client:     client,
		managed:    managed,
		logger:     logger,
		restartCh:  make(chan struct{}, 1),
	}
}

func (s *Supervisor) resolveBinary() (string, error) {
	if s.binPath == "" {
		return "", errors.New("未配置 mihomo 二进制路径")
	}
	if filepath.IsAbs(s.binPath) {
		if _, err := os.Stat(s.binPath); err == nil {
			return s.binPath, nil
		}
		return "", os.ErrNotExist
	}
	// Check executable directory first, then working directory, then PATH.
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), s.binPath)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	if _, err := os.Stat(s.binPath); err == nil {
		if abs, err := filepath.Abs(s.binPath); err == nil {
			return abs, nil
		}
		return s.binPath, nil
	}
	return exec.LookPath(s.binPath)
}

func (s *Supervisor) Start(parent context.Context) error {
	if !s.managed {
		s.logger.Info("mihomo process supervision disabled; using external API", "api", s.client.BaseURL())
		return nil
	}
	resolved, err := s.resolveBinary()
	if err != nil {
		s.mu.Lock()
		s.lastErr = "未找到 mihomo 可执行文件 (" + s.binPath + "): " + err.Error()
		s.mu.Unlock()
		s.logger.Warn("mihomo binary not found; gateway will start without local core", "bin", s.binPath, "error", err)
		return nil
	}
	s.mu.Lock()
	s.binPath = resolved
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.done = make(chan struct{})
	s.mu.Unlock()

	go s.loop(ctx)
	return nil
}

func (s *Supervisor) loop(ctx context.Context) {
	defer close(s.done)
	backoff := time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		startedAt := time.Now()
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		manualRestart := false
		select {
		case <-s.restartCh:
			manualRestart = true
		default:
		}
		if time.Since(startedAt) > 15*time.Second || manualRestart {
			backoff = time.Second
		}
		s.mu.Lock()
		s.restarts++
		if err != nil && !manualRestart {
			s.lastErr = err.Error()
		}
		s.mu.Unlock()

		if manualRestart {
			s.logger.Info("restarting managed mihomo process on demand")
			continue
		}
		s.logger.Warn("mihomo process exited; restarting", "error", err, "backoff", backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.restartCh:
			timer.Stop()
		case <-timer.C:
		}
		if backoff < 10*time.Second {
			backoff *= 2
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
		}
	}
}

func (s *Supervisor) runOnce(ctx context.Context) error {
	cmd := exec.Command(s.binPath, "-d", s.configDir, "-f", s.configFile)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s.mu.Lock()
	s.cmd = cmd
	s.running = true
	s.pid = cmd.Process.Pid
	s.lastErr = ""
	s.mu.Unlock()
	s.logger.Info("managed mihomo started", "pid", cmd.Process.Pid, "config", s.configFile)

	var wg sync.WaitGroup
	wg.Add(2)
	go s.captureLogs(&wg, stdout)
	go s.captureLogs(&wg, stderr)

	waitCh := make(chan error, 1)
	go func() {
		wg.Wait()
		waitCh <- cmd.Wait()
	}()

	select {
	case <-ctx.Done():
		s.terminateCmd(cmd)
		<-waitCh
	case <-s.restartCh:
		// Put token back so loop knows this was an intentional restart.
		select {
		case s.restartCh <- struct{}{}:
		default:
		}
		s.terminateCmd(cmd)
		<-waitCh
	case err = <-waitCh:
	}

	s.mu.Lock()
	s.running = false
	s.pid = 0
	s.cmd = nil
	s.mu.Unlock()
	return err
}

func (s *Supervisor) terminateCmd(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
	}
}

func (s *Supervisor) captureLogs(wg *sync.WaitGroup, r io.Reader) {
	defer wg.Done()
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := scanner.Text()
		s.mu.Lock()
		s.recentLogs = append(s.recentLogs, line)
		if len(s.recentLogs) > 40 {
			s.recentLogs = s.recentLogs[len(s.recentLogs)-40:]
		}
		s.mu.Unlock()
	}
}

func (s *Supervisor) Restart() error {
	if !s.managed {
		return errors.New("当前为外部 Mihomo 模式，不支持直接重启进程")
	}
	s.mu.Lock()
	hasLoop := s.done != nil
	s.mu.Unlock()
	if !hasLoop {
		return errors.New("Mihomo 守护进程未启动，请检查 MIHOMO_BIN 是否存在")
	}
	select {
	case s.restartCh <- struct{}{}:
	default:
	}
	return nil
}

func (s *Supervisor) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	done := s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *Supervisor) WaitReady(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		if _, err := s.client.Version(ctx); err == nil {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
	return false
}

func (s *Supervisor) Status(ctx context.Context) ProcessStatus {
	s.mu.Lock()
	st := ProcessStatus{
		Managed:    s.managed,
		Running:    s.running,
		PID:        s.pid,
		Restarts:   s.restarts,
		BinaryPath: s.binPath,
		LastError:  s.lastErr,
	}
	if len(s.recentLogs) > 0 {
		st.RecentLogs = append([]string(nil), s.recentLogs[max(0, len(s.recentLogs)-15):]...)
	}
	s.mu.Unlock()

	if ver, err := s.client.Version(ctx); err == nil {
		st.Version = ver
		if !s.managed {
			st.Running = true
		}
	}
	return st
}
