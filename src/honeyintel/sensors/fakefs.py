"""In-memory fake filesystem used by the fake shell.

Nothing here touches the real filesystem. Each shell session gets its own
copy-on-write overlay over a static base tree, capped at ``max_bytes`` so an
attacker cannot use ``echo ... >> file`` loops to exhaust honeypot memory.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field

from honeyintel.config import ShellConfig

_BIN_NAMES = (
    "bash cat chmod chown cp date dd df dmesg echo grep gunzip gzip hostname kill ln ls "
    "mkdir mount mv ps pwd rm rmdir sed sh sleep su tar touch uname"
).split()
_USR_BIN_NAMES = (
    "apt apt-get awk base64 crontab curl cut du env file find free head id last lscpu "
    "md5sum nano nproc openssl passwd perl python3 scp sha256sum sort ssh ssh-keygen "
    "sudo tail tee top tr uniq uptime users vim w wc wget which who whoami xargs"
).split()


@dataclass
class FakeFile:
    """A file in the fake filesystem. Binary data is stored latin-1 decoded."""

    content: str
    mode: str = "-rw-r--r--"
    owner: str = "root"
    date: str = "Apr 15  2024"
    downloaded: bool = False


@dataclass
class FakeFilesystem:
    """Per-session fake filesystem."""

    cfg: ShellConfig
    username: str = "root"
    client_ip: str | None = None
    max_bytes: int = 262_144
    files: dict[str, FakeFile] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    used_bytes: int = 0

    def __post_init__(self) -> None:
        home = "/root" if self.username == "root" else f"/home/{self.username}"
        self.home = home
        self.dirs = {
            "/",
            "/bin",
            "/boot",
            "/dev",
            "/dev/shm",
            "/etc",
            "/etc/ssh",
            "/etc/cron.d",
            "/etc/init.d",
            "/etc/systemd",
            "/etc/systemd/system",
            "/home",
            "/home/ubuntu",
            "/lib",
            "/media",
            "/mnt",
            "/opt",
            "/proc",
            "/root",
            "/root/.ssh",
            "/root/.cache",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local",
            "/usr/local/bin",
            "/usr/share",
            "/var",
            "/var/log",
            "/var/tmp",
            "/var/www",
            "/var/www/html",
            "/var/spool",
            "/var/spool/cron",
            "/var/spool/cron/crontabs",
            "/var/lib",
            home,
        }
        for name in _BIN_NAMES:
            self.files[f"/bin/{name}"] = FakeFile("\x7fELF\x02\x01\x01", "-rwxr-xr-x")
        for name in _USR_BIN_NAMES:
            self.files[f"/usr/bin/{name}"] = FakeFile("\x7fELF\x02\x01\x01", "-rwxr-xr-x")
        for path, content in self._static_files().items():
            self.files[path] = FakeFile(content)
        self.files["/etc/shadow"].mode = "-rw-r-----"
        self.files["/root/.bashrc"].date = "Oct 15  2021"
        self.files["/root/.profile"].date = "Dec  5  2019"

    # ------------------------------------------------------------------ content

    def _static_files(self) -> dict[str, str]:
        c = self.cfg
        cpu = "".join(
            f"processor\t: {i}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 79\n"
            f"model name\t: {c.cpu_model}\nstepping\t: 1\ncpu MHz\t\t: 2399.998\n"
            f"cache size\t: 35840 KB\nphysical id\t: 0\nsiblings\t: {c.cpu_count}\n"
            f"core id\t\t: {i}\ncpu cores\t: {c.cpu_count}\nflags\t\t: fpu vme de pse tsc msr "
            "pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht "
            "syscall nx lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma "
            "cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor\n"
            "bogomips\t: 4799.99\n\n"
            for i in range(max(1, c.cpu_count))
        )
        total = c.mem_total_kb
        return {
            "/etc/hostname": f"{c.hostname}\n",
            "/etc/hosts": f"127.0.0.1 localhost\n127.0.1.1 {c.hostname}\n\n"
            "# The following lines are desirable for IPv6 capable hosts\n"
            "::1     ip6-localhost ip6-loopback\n",
            "/etc/os-release": (
                f'PRETTY_NAME="{c.os_pretty_name}"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
                'VERSION="22.04.4 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\n'
                'ID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\n'
                'SUPPORT_URL="https://help.ubuntu.com/"\nUBUNTU_CODENAME=jammy\n'
            ),
            "/etc/issue": f"{c.os_pretty_name} \\n \\l\n\n",
            "/etc/issue.net": f"{c.os_pretty_name}\n",
            "/etc/lsb-release": "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\n"
            f'DISTRIB_DESCRIPTION="{c.os_pretty_name}"\n',
            "/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
            "/etc/passwd": (
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
                "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
                "sync:x:4:65534:sync:/bin:/bin/sync\n"
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
                "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
                "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
                "mysql:x:113:118:MySQL Server,,,:/nonexistent:/bin/false\n"
                "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
            ),
            "/etc/shadow": (
                "root:*:19800:0:99999:7:::\ndaemon:*:19800:0:99999:7:::\n"
                "www-data:*:19800:0:99999:7:::\nsshd:*:19800:0:99999:7:::\n"
                "mysql:!:19800:0:99999:7:::\nubuntu:!:19800:0:99999:7:::\n"
            ),
            "/etc/group": "root:x:0:\nadm:x:4:syslog,ubuntu\nsudo:x:27:ubuntu\nwww-data:x:33:\nubuntu:x:1000:\n",
            "/etc/crontab": (
                "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"
                "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
                "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.daily\n"
            ),
            "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
            "PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\n"
            "X11Forwarding yes\nPrintMotd no\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
            "/proc/cpuinfo": cpu,
            "/proc/meminfo": (
                f"MemTotal:       {total} kB\nMemFree:        {total // 3} kB\n"
                f"MemAvailable:   {int(total * 0.72)} kB\nBuffers:          61344 kB\n"
                f"Cached:         {total // 4} kB\nSwapCached:            0 kB\n"
                "SwapTotal:             0 kB\nSwapFree:              0 kB\n"
            ),
            "/proc/version": f"Linux version {c.kernel} (buildd@lcy02-amd64-051) "
            "(x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld (GNU Binutils "
            "for Ubuntu) 2.38) #115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024\n",
            "/proc/uptime": "3553012.42 7031922.80\n",
            "/proc/loadavg": "0.08 0.03 0.01 1/131 48211\n",
            "/proc/mounts": "/dev/root / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"
            "devtmpfs /dev devtmpfs rw,relatime,size=2009684k,nr_inodes=502421,mode=755 0 0\n"
            "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
            "tmpfs /run tmpfs rw,nosuid,nodev,size=403048k,mode=755 0 0\n",
            "/root/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
            '[ -z "$PS1" ] && return\nHISTCONTROL=ignoredups:ignorespace\nshopt -s histappend\n'
            "HISTSIZE=1000\nHISTFILESIZE=2000\n",
            "/root/.profile": "# ~/.profile: executed by Bourne-compatible login shells.\n"
            'if [ "$BASH" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\n'
            "mesg n 2> /dev/null || true\n",
            "/root/.bash_history": "apt update\napt upgrade -y\nsystemctl restart apache2\nexit\n",
            "/home/ubuntu/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n",
            "/var/www/html/index.html": "<html><body><h1>It works!</h1></body></html>\n",
            "/var/log/auth.log": "",
            "/var/log/syslog": "",
        }

    # ------------------------------------------------------------------ paths

    def resolve(self, cwd: str, path: str) -> str:
        """Resolve ``path`` relative to ``cwd`` (handles ``~``, ``.``, ``..``)."""
        if not path:
            return cwd
        if path == "~" or path.startswith("~/"):
            path = self.home + path[1:]
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        resolved = posixpath.normpath(path)
        if resolved.startswith("//"):
            resolved = "/" + resolved.lstrip("/")
        return resolved

    def is_dir(self, path: str) -> bool:
        return path in self.dirs

    def is_file(self, path: str) -> bool:
        return path in self.files

    def exists(self, path: str) -> bool:
        return self.is_dir(path) or self.is_file(path)

    def listdir(self, path: str) -> list[str]:
        """Names of the direct children of ``path`` (sorted)."""
        prefix = path.rstrip("/") + "/"
        names = {p[len(prefix) :] for p in self.files if p.startswith(prefix) and "/" not in p[len(prefix) :]}
        names |= {
            d[len(prefix) :] for d in self.dirs if d != path and d.startswith(prefix) and "/" not in d[len(prefix) :]
        }
        return sorted(names)

    def read(self, path: str) -> str | None:
        node = self.files.get(path)
        return None if node is None else node.content

    # ------------------------------------------------------------------ mutation

    @staticmethod
    def _readonly(path: str) -> bool:
        return path == "/proc" or path.startswith(("/proc/", "/sys/")) or path == "/sys"

    def write(self, path: str, data: str, append: bool = False, downloaded: bool = False) -> str | None:
        """Write a file. Returns an error message or ``None`` on success."""
        if self._readonly(path):
            return f"{path}: Read-only file system"
        if path in self.dirs:
            return f"{path}: Is a directory"
        parent = posixpath.dirname(path) or "/"
        if parent not in self.dirs:
            return f"{path}: No such file or directory"
        existing = self.files.get(path)
        old_len = len(existing.content) if existing else 0
        new_content = (existing.content if (existing and append) else "") + data
        delta = len(new_content) - old_len
        if self.used_bytes + delta > self.max_bytes:
            return f"{path}: No space left on device"
        self.used_bytes = max(0, self.used_bytes + delta)
        if existing is not None:
            existing.content = new_content
            existing.downloaded = existing.downloaded or downloaded
        else:
            self.files[path] = FakeFile(new_content, date="Oct 12 10:14", downloaded=downloaded)
        return None

    def mkdir(self, path: str, parents: bool = False) -> str | None:
        if self._readonly(path):
            return f"cannot create directory '{path}': Read-only file system"
        if path in self.dirs:
            return None if parents else f"cannot create directory '{path}': File exists"
        if path in self.files:
            return f"cannot create directory '{path}': File exists"
        parent = posixpath.dirname(path) or "/"
        if parent not in self.dirs:
            if not parents:
                return f"cannot create directory '{path}': No such file or directory"
            err = self.mkdir(parent, parents=True)
            if err:
                return err
        if len(self.dirs) > 2000:
            return f"cannot create directory '{path}': No space left on device"
        self.dirs.add(path)
        return None

    def remove(self, path: str, recursive: bool = False) -> str | None:
        if path in self.files:
            self.used_bytes = max(0, self.used_bytes - len(self.files[path].content))
            del self.files[path]
            return None
        if path in self.dirs:
            if not recursive:
                return f"cannot remove '{path}': Is a directory"
            prefix = path.rstrip("/") + "/"
            for f in [p for p in self.files if p.startswith(prefix)]:
                self.used_bytes = max(0, self.used_bytes - len(self.files[f].content))
                del self.files[f]
            self.dirs = {d for d in self.dirs if not (d == path or d.startswith(prefix))} | {"/"}
            return None
        return f"cannot remove '{path}': No such file or directory"

    def set_executable(self, path: str, executable: bool) -> bool:
        node = self.files.get(path)
        if node is None:
            return path in self.dirs
        node.mode = "-rwxr-xr-x" if executable else "-rw-r--r--"
        return True
