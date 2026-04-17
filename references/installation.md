# Installation

Detailed install steps per OS. All three scanners are optional — the skill skips missing ones and reports them as gaps in the final summary.

## macOS (Homebrew)

```bash
brew install nikto nuclei
brew install --cask docker
open -a Docker                # wait for the whale in the menu bar to settle
docker pull zaproxy/zap-stable
nuclei -update-templates
```

## Debian / Ubuntu

```bash
sudo apt update
sudo apt install nikto docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"  # then log out and back in
docker pull zaproxy/zap-stable

# Nuclei isn't in apt repos yet — grab the release binary:
NUCLEI_VERSION="3.2.0"
curl -L -o /tmp/nuclei.zip \
  "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"
sudo unzip -o /tmp/nuclei.zip -d /usr/local/bin
sudo chmod +x /usr/local/bin/nuclei
nuclei -update-templates
```

## Arch

```bash
sudo pacman -S nikto docker
yay -S nuclei-bin           # AUR
sudo systemctl enable --now docker
docker pull zaproxy/zap-stable
nuclei -update-templates
```

## Windows (WSL2 recommended)

Run the Debian/Ubuntu steps inside a WSL2 distro. Docker Desktop on Windows exposes the daemon to WSL2 automatically if you enable it in Settings → Resources → WSL integration.

Native Windows installs of Nikto and Nuclei exist but the wrappers in this skill use POSIX shell; stick with WSL unless you want to rewrite them.

## Verify

```bash
nikto -Version
docker run --rm zaproxy/zap-stable zap-baseline.py --help | head -n 3
nuclei -version
```

All three should print a version. If not, the matching wrapper script will skip that scanner when invoked.

## Disk and bandwidth

- Nikto: ~10MB + plugin DB.
- ZAP Docker image: ~1.0GB (one-time).
- Nuclei templates: ~10k files, ~200MB. Update weekly.
