"""Optional PDF export through a Chromium-based browser that is already installed (Chrome, Edge, Chromium).
No Python dependency: the browser prints the HTML report in headless mode."""
import os
import pathlib
import shutil
import tempfile

from .runner import run

_CANDIDATES = ["chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge", "microsoft-edge",
               r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
               r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
               "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
               "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
               "/Applications/Chromium.app/Contents/MacOS/Chromium"]


def find_browser():
    env = os.environ.get("SOLTRIAGE_BROWSER")
    if env and (os.path.isfile(env) or shutil.which(env)):
        return shutil.which(env) or env
    for c in _CANDIDATES:
        p = shutil.which(c) if not os.path.isabs(c) else (c if os.path.isfile(c) else None)
        if p:
            return p
    return None


def html_to_pdf(html_text, out_path, timeout=180):
    """Returns None on success, or a message saying why no PDF was made."""
    browser = find_browser()
    if not browser:
        return ("No Chrome, Edge or Chromium found for PDF export. Open the HTML report and use Print > Save as PDF, "
                "or set SOLTRIAGE_BROWSER to the browser's path.")
    tmpdir = tempfile.mkdtemp(prefix="soltriage-pdf-")
    try:
        src = os.path.join(tmpdir, "report.html")
        with open(src, "w", encoding="utf-8") as f:
            f.write(html_text)
        out_abs = os.path.abspath(out_path)
        args = [browser, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run", "--disable-extensions",
                "--disable-sync", "--disable-background-networking", "--disable-component-update", "--no-default-browser-check",
                f"--user-data-dir={os.path.join(tmpdir, 'profile')}", "--no-pdf-header-footer", "--print-to-pdf-no-header",
                f"--print-to-pdf={out_abs}", pathlib.Path(src).as_uri()]
        r = run(args, timeout=timeout)
        if os.path.isfile(out_abs) and os.path.getsize(out_abs) > 1000:
            return None
        return "The browser did not produce a PDF: " + ((r.stderr or r.stdout).strip().splitlines() or ["no output"])[-1][:200]
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
