package main

import (
    "embed"
    "fmt"
    "io/fs"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "time"
)

//go:embed all:runtime
var embedFS embed.FS

const runtimeDirName = "shahrakh-net-runtime"
const runtimeMarker = ".runtime-ok"

const defaultArgs = "--no-gui"

func extractEmbedded(dest string) error {
    // اگر runtime از قبل استخراج شده، دوباره آن‌ها را بازنستاستخراج می‌کنیم.
    marker := filepath.Join(dest, runtimeMarker)
    if _, err := os.Stat(marker); err == nil {
        return nil
    }
    // پاک‌سازی هر فایل قدیمی (حتی پاره‌کار یا خراب)
    os.RemoveAll(dest)
    walkErr := fs.WalkDir(embedFS, "runtime", func(path string, d fs.DirEntry, err error) error {
        if err != nil {
            return err
        }
        rel := strings.TrimPrefix(path, "runtime/")
        full := filepath.Join(dest, rel)
        if d.IsDir() {
            return os.MkdirAll(full, 0755)
        }
        data, err := embedFS.ReadFile(path)
        if err != nil {
            return err
        }
        if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
            return err
        }
        mode := os.FileMode(0644)
        if strings.HasSuffix(full, ".exe") || strings.HasSuffix(full, ".dll") ||
            strings.HasSuffix(full, ".pyd") || strings.HasSuffix(full, ".zip") {
            mode = 0755
        }
        return os.WriteFile(full, data, mode)
    })
    if walkErr != nil {
        os.RemoveAll(dest)
        return walkErr
    }
    return os.WriteFile(marker, []byte("ok"), 0644)
}

func main() {
    tempEnv := os.Getenv("TEMP")
    if tempEnv == "" {
        tempEnv = os.Getenv("TMPDIR")
    }
    if tempEnv == "" {
        tempEnv = "."
    }
    runtime, err := filepath.Abs(filepath.Join(tempEnv, runtimeDirName))
    if err != nil {
        fmt.Fprintln(os.Stderr, "خطا در آماده‌سازی مسیر اجرا:", err)
        os.Exit(1)
    }

    if err := extractEmbedded(runtime); err != nil {
        fmt.Fprintln(os.Stderr, "خطا در آماده‌سازی فایل‌های اجرایی:", err)
        fmt.Fprintln(os.Stderr, "مسیر:", runtime)
        pause()
        os.Exit(1)
    }

    pythonExe := filepath.Join(runtime, "python.exe")
    appPy := filepath.Join(runtime, "app.py")
    if _, err := os.Stat(appPy); err != nil {
        fmt.Fprintln(os.Stderr, "app.py یافت نشد:", err)
        pause()
        os.Exit(1)
    }

    userArgs := os.Args[1:]
    useDefaultCli := len(userArgs) == 0
    if useDefaultCli {
        userArgs = []string{defaultArgs}
    }

    fmt.Fprintln(os.Stderr, "شبکه‌سنج — راه‌اندازی")
    fmt.Fprintln(os.Stderr, "مسیر اجرا:", runtime)

    args := append([]string{appPy}, userArgs...)
    cmd := exec.Command(pythonExe, args...)
    cmd.Dir = runtime
    cmd.Stdin = os.Stdin
    cmd.Stdout = os.Stdout
    cmd.Stderr = os.Stderr

    err = cmd.Run()
    exitCode := 0
    if err != nil {
        if exitErr, ok := err.(*exec.ExitError); ok {
            exitCode = exitErr.ExitCode()
        } else {
            fmt.Fprintln(os.Stderr, "خطا در اجرای شبکه‌سنج:", err)
            exitCode = 1
        }
    }

    // نگه داشتن کنسول تا فشار Enter توسط کاربر (روی موفقیت و خطا)
    fmt.Fprintln(os.Stderr)
    fmt.Fprintf(os.Stderr, "[وضعیت خروج: %d]\n", exitCode)
    pause()

    os.Exit(exitCode)
}

func pause() {
    fmt.Fprintln(os.Stderr, "برای بسته‌شدن فشار Enter را بزنید...")
    buf := make([]byte, 4)
    _, _ = os.Stdin.Read(buf)
}

func timeNow() time.Time {
    return time.Now()
}
