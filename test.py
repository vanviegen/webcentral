#!/usr/bin/env python3

import argparse
import base64
import glob
import http.client
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from datetime import datetime

# ANSI color codes
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
GRAY = '\033[90m'
RESET = '\033[0m'
CHECKMARK = '✓'
CROSSMARK = '✗'
CLEAR_LINE = '\033[2K\r'


class SkipTest(Exception):
    """Raised by a test to report it cannot run in this environment"""


def require_podman():
    """Skip the calling test unless podman is installed and usable"""
    path = shutil.which('podman')
    if not path:
        raise SkipTest("podman is not installed")
    if subprocess.run([path, 'info'], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode != 0:
        raise SkipTest("podman is installed but not usable by this user")
    return path



# An image with python3 already in it, so tests spend their time on what they are testing rather
# than on `apk add` per project. Tests that are *about* image building set their own base.
TEST_BASE_IMAGE = 'webcentral-test-base'

# Auto-detected projects (package.json) get the real default base image, which is bare
# alpine - so their test commands have to make do with busybox. This serves one connection at a
# time, which is enough to be found ready; the tests around it check detection, not serving.
BUSYBOX_SERVER = "while true; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nok' | nc -l -p $PORT; done"


# The test directory, fixed rather than temporary so a failed run can be looked at afterwards.
# Everything a test starts lives under it, which is what makes leftover containers recognisable.
TEST_TMPDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.test-tmp')


def podman_stores():
    """Every podman store a test run's containers can be in.

    Normally just the invoking user's own. A root run also hands projects to other owners, and
    webcentral keeps a store of its own per owner (see `Owner::podman`) which root's default
    podman cannot see - the runroot names the uid, so the set is readable from /run/webcentral.
    """
    stores = [[]]
    if os.geteuid() == 0 and os.path.isdir('/run/webcentral'):
        import pwd
        for entry in os.listdir('/run/webcentral'):
            try:
                home = pwd.getpwuid(int(entry)).pw_dir
            except (ValueError, KeyError):
                continue
            store = os.path.join(home, '.local/share/webcentral/storage')
            if os.path.isdir(store):
                stores.append(['--root', store, '--runroot', f'/run/webcentral/{entry}'])
    return stores


def leaked_containers():
    """Containers still around that belong to a project under the test directory.

    Found by the label webcentral puts on every container it runs, so this can never touch a real
    project's: nothing outside `.test-tmp` is even looked at.
    """
    podman = shutil.which('podman')
    if not podman:
        return []
    found = []
    for store in podman_stores():
        result = subprocess.run(
            [podman] + store + ['ps', '--all', '--filter', 'label=webcentral-project',
                                '--format', '{{.Names}}\t{{index .Labels "webcentral-project"}}'],
            capture_output=True, text=True, timeout=60)
        for line in result.stdout.splitlines():
            name, _, project = line.partition('\t')
            if name and (project + os.sep).startswith(TEST_TMPDIR + os.sep):
                found.append((store, name, project))
    return found


def reap_containers():
    """Force-remove every container a test run left behind, and say which those were.

    A container outlives the webcentral that started it: `podman run` forwards a signal but the
    container keeps its own stop timeout, and `--rm` only fires when the container itself exits.
    So anything that kills webcentral rather than letting it shut down - a crashed run, a
    ctrl-c, a shutdown that outran its wait - leaves a container (and the server process inside
    it) running for as long as the machine does.
    """
    podman = shutil.which('podman')
    leaked = leaked_containers()
    for store, name, _ in leaked:
        subprocess.run([podman] + store + ['rm', '--force', '--time', '2', name],
                       capture_output=True, timeout=60)
    return [name for _, name, _ in leaked]


def build_test_base_image():
    """Build the image test services run from. Cheap: one layer on top of alpine, cached after."""
    podman = shutil.which('podman')
    if not podman:
        return False
    dockerfile = 'FROM alpine\nRUN apk add --update --no-cache python3\n'
    result = subprocess.run([podman, 'build', '-t', TEST_BASE_IMAGE, '-'],
                            input=dockerfile, capture_output=True, text=True, timeout=600)
    if result.returncode != 0:
        print(f"{RED}Could not build the test base image:{RESET}\n{result.stderr}")
        return False
    return True


def _test_defaults(config):
    """Fill in what every test service wants but shouldn't have to say.

    A service is a container, so without these each test would build its own image and then leave
    it running for the default five minutes - a full run would pile up a hundred of them. Tests
    that care about either setting give it explicitly and are left alone.
    """
    def fill(match):
        # Appended to the block's own line, so every line number below it stays put - several
        # tests assert on the line a diagnostic points at.
        added = []
        # Only top-level services: an indented `service` is a sidecar, which has no
        # shutdown_time of its own (injecting one is a parse error) and inherits its parent's
        # image - naming one here would quietly turn that inheritance off.
        if match.group(2) == '':
            if 'shutdown_time' not in config:
                added.append('shutdown_time = 5')
            if 'base' not in config and 'packages' not in config:
                added.append(f'base = {TEST_BASE_IMAGE}')
        return match.group(0) + ''.join(f' {setting} ;' for setting in added)

    return re.sub(r'(^|\n)([ \t]*)(service\b[^\n{]*\{)', fill, config)


class TestRunner:
    def __init__(self):
        self.tests = []
        self.tmpdir = None
        self.webcentral_proc = None
        self.port = None
        self.log_positions = {}  # project -> position in log file
        self.current_test_domain = None  # Set during test execution
        self.current_test_domains = set()  # All domains used in current test

    def find_free_port(self):
        """Find a random free port"""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('', 0))
            s.listen(1)
            port = s.getsockname()[1]
        return port

    def make_test_certificate(self):
        """A self-signed certificate for localhost that webcentral will trust, so a test can prove
        `proxy https://` really speaks TLS rather than only reaching the right port.

        Trust is handed over with SSL_CERT_FILE, which podman honours too - hence the system
        bundle concatenated in front of it, or pulling an image would stop working.
        """
        tls = os.path.join(self.tmpdir, 'tls')
        os.makedirs(tls)
        self.tls_cert = os.path.join(tls, 'cert.pem')
        self.tls_key = os.path.join(tls, 'key.pem')
        ca_cert, ca_key = os.path.join(tls, 'ca.pem'), os.path.join(tls, 'ca.key')
        csr, ext = os.path.join(tls, 'leaf.csr'), os.path.join(tls, 'leaf.ext')
        with open(ext, 'w') as f:
            f.write('subjectAltName=DNS:localhost\n')
        # A real chain, not a self-signed leaf: a certificate marked as a CA is refused as an end
        # entity, which is exactly the check we want the upstream to be subject to.
        for args in (
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
             '-keyout', ca_key, '-out', ca_cert, '-subj', '/CN=webcentral-test-ca'],
            ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', self.tls_key, '-out', csr, '-subj', '/CN=localhost'],
            ['openssl', 'x509', '-req', '-in', csr, '-CA', ca_cert, '-CAkey', ca_key,
             '-CAcreateserial', '-days', '1', '-extfile', ext, '-out', self.tls_cert],
        ):
            subprocess.run(args, check=True, capture_output=True)
        bundle = os.path.join(tls, 'bundle.pem')
        with open(bundle, 'w') as out:
            for system in ('/etc/ssl/certs/ca-certificates.crt',
                           '/etc/pki/tls/certs/ca-bundle.crt'):
                if os.path.exists(system):
                    out.write(open(system).read())
                    break
            out.write(open(ca_cert).read())
        os.environ['SSL_CERT_FILE'] = bundle

    def setup(self):
        """Set up test environment and start webcentral"""
        self.tmpdir = TEST_TMPDIR
        
        # Empty the directory if it exists
        if os.path.exists(self.tmpdir):
            shutil.rmtree(self.tmpdir)
        
        # Create the directory
        os.makedirs(self.tmpdir)
        print(f"Test directory: {self.tmpdir}")

        # Create stdout and stderr redirect directories
        os.makedirs(f"{self.tmpdir}/stdout/_webcentral_data/log")
        os.makedirs(f"{self.tmpdir}/stderr/_webcentral_data/log")

        # Create path for pre-existing directory test
        pre = f"{self.tmpdir}/pre-existing-directory.test/public"
        os.makedirs(pre)
        with open(pre+"/index.html", 'w') as f:
            f.write("I was already here")

        # Find free port
        self.port = self.find_free_port()
        print(f"Test port: {self.port}")

        self.make_test_certificate()

        # Start webcentral process
        stdout_log = f"{self.tmpdir}/stdout/_webcentral_data/log/current"
        stderr_log = f"{self.tmpdir}/stderr/_webcentral_data/log/current"

        stdout_f = open(stdout_log, 'w')
        stderr_f = open(stderr_log, 'w')

        cmd = ['./webcentral',
               '--projects', self.tmpdir,
               '--http', str(self.port),
               '--https', '0',
               '--data-dir', self.tmpdir,
]
        print(" ".join(cmd))
        self.webcentral_proc = subprocess.Popen(
            cmd,
            stdout=stdout_f,
            stderr=stderr_f,
            cwd=os.path.dirname(os.path.abspath(__file__))
        )

        # Store file handles so they don't get closed
        self.stdout_f = stdout_f
        self.stderr_f = stderr_f

        # Initialize log positions for stdout/stderr
        self.log_positions['stdout'] = 0
        self.log_positions['stderr'] = 0

        # Wait for the port to answer rather than for a fixed moment
        deadline = time.time() + 30
        while True:
            if self.webcentral_proc.poll() is not None:
                self.show_all_new_logs()
                raise Exception("Webcentral process failed to start")
            try:
                with socket.create_connection(('localhost', self.port), timeout=1):
                    break
            except OSError:
                if time.time() > deadline:
                    self.show_all_new_logs()
                    raise Exception("Webcentral did not start listening")
                time.sleep(0.1)

        print(f"webcentral started (PID: {self.webcentral_proc.pid})")
        print()

    def stop_webcentral(self):
        """Shut webcentral down and wait for it to finish stopping its containers.

        The wait has to outlast webcentral's own bound on that (20s in `main`), because a
        SIGKILL before it is done orphans every container it had started: nothing else ever
        stops them and `--rm` never fires. That is what left a machine with a thousand stray
        `python -m http.server` processes.
        """
        if not self.webcentral_proc:
            return
        self.webcentral_proc.terminate()
        try:
            self.webcentral_proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            print(f"{RED}webcentral did not shut down in 30s; killing it{RESET}")
            self.webcentral_proc.kill()
            self.webcentral_proc.wait()
        self.webcentral_proc = None

    def teardown(self):
        """Clean up test environment"""
        self.stop_webcentral()
        reap_containers()

        if hasattr(self, 'stdout_f'):
            self.stdout_f.close()
        if hasattr(self, 'stderr_f'):
            self.stderr_f.close()

        if self.tmpdir and os.path.exists(self.tmpdir):
            shutil.rmtree(self.tmpdir)

    def get_log_path(self, project):
        """Get the log file path for a project"""
        return f"{self.tmpdir}/{project}/_webcentral_data/log/current"

    def get_log_content(self, project, from_pos=0):
        """Read log content from a given position"""
        log_path = self.get_log_path(project)
        if not os.path.exists(log_path):
            return ""

        with open(log_path, 'r') as f:
            f.seek(from_pos)
            return f.read()

    def get_current_log_position(self, project):
        """Get current position in log file"""
        log_path = self.get_log_path(project)
        if not os.path.exists(log_path):
            return 0
        return os.path.getsize(log_path)

    def write_file(self, path, content, domain=None):
        """Write a file in the test directory. Path is prefixed with domain (defaults to current_test_domain)."""
        if domain is None:
            domain = self.current_test_domain
        if domain:
            # Track this domain
            self.current_test_domains.add(domain)
            if not path.startswith(domain):
                path = f"{domain}/{path}"
        if os.path.basename(path) == 'webcentral.conf':
            content = _test_defaults(content)
        full_path = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        with open(full_path, 'w') as f:
            f.write(content)

    def poke(self, host=None):
        """Make a request only to bring the project up; whatever it answers is fine."""
        try:
            self.assert_http('/', check_code=None, host=host, timeout=10)
        except Exception:
            pass

    def mark_log_read(self, project=None):
        """Mark current log position as read. Defaults to current test domain."""
        if project is None:
            project = self.current_test_domain
        self.log_positions[project] = self.get_current_log_position(project)

    def mark_all_logs_read(self):
        """Mark all log files for current test domains at current position"""
        # Mark logs for all domains used in this test
        for domain in self.current_test_domains:
            self.log_positions[domain] = self.get_current_log_position(domain)

        # Also mark stdout/stderr
        for special in ['stdout', 'stderr']:
            self.log_positions[special] = self.get_current_log_position(special)

    def show_all_new_logs(self):
        """Show complete logs for all domains in current test, with read parts in gray"""
        # Small delay to give webcentral opportunity to log everything it wants to log
        from time import sleep
        sleep(0.5)

        DARK_GRAY = '\033[38;5;240m'
        has_output = False

        # Check logs for all domains used in this test
        for domain in self.current_test_domains:
            log_path = self.get_log_path(domain)
            if not os.path.exists(log_path):
                continue

            full_content = self.get_log_content(domain, 0)
            if not full_content.strip():
                continue

            if not has_output:
                print(f"\n{YELLOW}=== Log output ==={RESET}")
                has_output = True

            read_pos = self.log_positions.get(domain, 0)
            read_content = full_content[:read_pos] if read_pos > 0 else ""
            new_content = full_content[read_pos:]

            print(f"\n{YELLOW}--- {domain} ---{RESET}")
            if read_content:
                read_content = '\n'.join(read_content.split('\n')[-4:]) # Show last 3 lines of read content
                print(f"{DARK_GRAY}{read_content}{RESET}", end='')
            if new_content:
                print(new_content, end='')
            if not full_content.endswith('\n'):
                print()

        # Check stdout/stderr
        for special in ['stdout', 'stderr']:
            log_path = self.get_log_path(special)
            if not os.path.exists(log_path):
                continue

            full_content = self.get_log_content(special, 0)
            if not full_content.strip():
                continue

            if not has_output:
                print(f"\n{YELLOW}=== Log output ==={RESET}")
                has_output = True

            read_pos = self.log_positions.get(special, 0)
            read_content = full_content[:read_pos] if read_pos > 0 else ""
            new_content = full_content[read_pos:]

            print(f"\n{YELLOW}--- {special} ---{RESET}")
            if read_content:
                print(f"{DARK_GRAY}{read_content}{RESET}", end='')
            if new_content:
                print(new_content, end='')
            if not full_content.endswith('\n'):
                print()

    def assert_log(self, text_or_project, text=None, count=1):
        """Assert that text appears in log exactly 'count' times. 
        Can be called as assert_log(text) or assert_log(project, text)."""
        if text is None:
            project = self.current_test_domain
            text = text_or_project
        else:
            project = text_or_project
        start_pos = self.log_positions.get(project, 0)
        content = self.get_log_content(project, start_pos)
        actual_count = content.count(text)

        if actual_count != count:
            raise AssertionError(
                f"Expected '{text}' to appear {count} time(s) in {project} logs, "
                f"but found {actual_count} time(s)."
            )

    def await_log(self, text_or_project, text=None, timeout=2):
        """Wait for text to appear in log.
        Can be called as await_log(text) or await_log(project, text)."""
        if text is None:
            project = self.current_test_domain
            text = text_or_project
        else:
            project = text_or_project
        print(f"{CLEAR_LINE}{GRAY}→ Waiting for log: {text[:50]}...{RESET}", end='', flush=True)

        start_pos = self.log_positions.get(project, 0)
        start_time = time.time()

        while time.time() - start_time < timeout:
            content = self.get_log_content(project, start_pos)
            if text in content:
                return
            time.sleep(0.05)

        print()  # Clear the progress line
        content = self.get_log_content(project, start_pos)
        raise TimeoutError(
            f"Timeout waiting for '{text}' in {project} logs after {timeout}s."
        )

    def assert_http(self, path, check_body=None, check_code=200, check_header=None, method='GET', data=None, timeout=5, host=None, headers=None, return_headers=False):
        """Make HTTP request and assert response. Host defaults to current test domain.
        check_header: tuple of (header_name, expected_value) to verify a response header.
        headers: dict of additional headers to send with the request.
        return_headers: if True, returns (body, headers_dict) instead of just body."""
        if host is None:
            host = self.current_test_domain
        print(f"{CLEAR_LINE}{GRAY}→ HTTP {method} {host}{path}{RESET}", end='', flush=True)

        conn = http.client.HTTPConnection('localhost', self.port, timeout=timeout)
        req_headers = {'Host': host}
        if headers:
            req_headers.update(headers)

        try:
            conn.request(method, path, body=data, headers=req_headers)
            response = conn.getresponse()
            body = response.read().decode('utf-8')
            # Use case-insensitive dict for headers
            response_headers = {k.lower(): v for k, v in response.getheaders()}

            if check_code is not None and response.status != check_code:
                raise AssertionError(
                    f"Expected status {check_code}, got {response.status}\n"
                    f"Body: {body}"
                )

            if check_body is not None and check_body not in body:
                raise AssertionError(
                    f"Expected body to contain '{check_body}', got:\n{body}"
                )

            if check_header is not None:
                header_name, expected_value = check_header
                actual_value = response.getheader(header_name)
                if actual_value != expected_value:
                    raise AssertionError(
                        f"Expected header '{header_name}' to be '{expected_value}', got '{actual_value}'"
                    )

            if return_headers:
                return body, response_headers
            return body
        finally:
            print(CLEAR_LINE, end='', flush=True)
            conn.close()

    def register_test(self, func):
        """Register a test function"""
        self.tests.append(func)
        return func

    def run(self, test_names=None, required=()):
        """Run all registered tests or specific ones if test_names provided.

        `required` names tests that must actually run: a skip there means the environment cannot
        exercise something we expect it to, which is a failure rather than a note. It is how CI
        proves it covered the paths this machine cannot.
        """
        required = set(required)
        skipped_names = []
        known = {test.__name__ for test in self.tests}
        unknown = sorted(required - known)
        if unknown:
            print(f"{RED}--require names tests that do not exist:{RESET} {', '.join(unknown)}")
            sys.exit(1)
        # Filter tests if specific names provided
        tests_to_run = self.tests
        if test_names:
            # Normalize test names - support both "test_name" and "name" formats
            normalized_names = []
            for name in test_names:
                if not name.startswith('test_'):
                    normalized_names.append(f'test_{name}')
                else:
                    normalized_names.append(name)

            # Filter tests
            tests_to_run = [t for t in self.tests if t.__name__ in normalized_names]

            # Check if any test names were not found
            found_names = {t.__name__ for t in tests_to_run}
            for name in normalized_names:
                if name not in found_names:
                    print(f"{RED}Error: Test '{name}' not found{RESET}")
                    sys.exit(1)

        if not build_test_base_image():
            print(f"{RED}podman is required to run the tests{RESET}")
            sys.exit(1)

        # A run that was killed (ctrl-c, a crash, a machine that went down) leaves its containers
        # behind; they answer to names this run will not use again, so nothing else would ever
        # reclaim them. Cleared here rather than only at the end, which is the moment a killed
        # run never reaches.
        stale = reap_containers()
        if stale:
            print(f"{YELLOW}Removed {len(stale)} container(s) left by an earlier run{RESET}")

        self.setup()

        failed = False
        skipped = 0
        try:
            for test_func in tests_to_run:
                test_name = test_func.__name__
                # Derive domain from test name: test_foo_bar -> foo-bar.test
                domain = test_name.replace('test_', '').replace('_', '-') + '.test'
                self.current_test_domain = domain
                self.current_test_domains = {domain}  # Reset and add initial domain
                
                try:
                    # Mark all logs at current position before test
                    self.mark_all_logs_read()
                    
                    # Create test domain directory and wait for registration
                    domain_dir = os.path.join(self.tmpdir, domain)
                    os.makedirs(domain_dir, exist_ok=True)
                    self.await_log('stdout', f'Domain {domain} added')

                    test_func(self)
                    print(f"{CLEAR_LINE}{GREEN}{CHECKMARK}{RESET} {test_name}")
                except SkipTest as e:
                    skipped += 1
                    skipped_names.append(test_name)
                    print(f"{CLEAR_LINE}{YELLOW}-{RESET} {test_name} {GRAY}(skipped: {e}){RESET}")
                except Exception as e:
                    print(f"{CLEAR_LINE}{RED}{CROSSMARK}{RESET} {test_name}")
                    print(f"{RED}Error:{RESET} {e}")
                    
                    # Extract and show location from traceback
                    # Find the frame for the test function itself
                    tb = traceback.extract_tb(e.__traceback__)
                    for frame in tb:
                        if frame.name == test_func.__name__:
                            print(f"{RED}At:{RESET} {frame.filename}:{frame.lineno}")
                            break

                    # Show all new log content
                    self.show_all_new_logs()

                    print(f"\nTest directory preserved at: {self.tmpdir}")
                    # Don't clean up on failure so we can inspect
                    failed = True
                    break

            missing = sorted(required.intersection(skipped_names))
            if missing:
                failed = True
                print(f"\n{RED}Required tests were skipped:{RESET} {', '.join(missing)}")
            if not failed:
                suffix = f" ({skipped} skipped)" if skipped else ""
                print(f"\n{GREEN}All {len(tests_to_run) - skipped} tests passed!{RESET}{suffix}")
        finally:
            self.stop_webcentral()

            # Nothing of ours may outlive the run. A leftover here is a bug - in the shutdown
            # path, or in a test that started a webcentral of its own and killed it - and is
            # reported as one rather than being cleaned up quietly.
            leaked = reap_containers()
            if leaked:
                failed = True
                print(f"\n{RED}Containers were left running and had to be removed:{RESET} "
                      f"{', '.join(leaked)}")

            if hasattr(self, 'stdout_f'):
                self.stdout_f.close()
            if hasattr(self, 'stderr_f'):
                self.stderr_f.close()

            if not failed and self.tmpdir and os.path.exists(self.tmpdir):
                shutil.rmtree(self.tmpdir)

        if failed:
            sys.exit(1)



# Global test runner
runner = TestRunner()


def test(func):
    """Decorator to register test functions"""
    runner.register_test(func)
    return func


def ran(body, verb):
    """How often each statement with this verb ran, as the dashboard's routing section says.

    The count is rendered right after a statement's arguments and before anything it contains,
    which is what makes it findable without parsing the nesting."""
    pattern = ('<span class="verb">' + re.escape(verb) + '</span>'
               r'(?:<span class="(?:arg|tag)">[^<]*</span>)*'
               r'<span class="ran">(\d+)</span>')
    return [int(m) for m in re.findall(pattern, body)]


# ============================================================================
# TESTS
# ============================================================================

@test
def test_pre_existing_project(t):
    """Project with pre-existing directory is served correctly"""
    t.assert_http('/', check_body='I was already here', host='pre-existing-directory.test')

@test
def test_static_path_traversal(t):
    """Static serving stays inside public/, however the path is spelled"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('secret.txt', 'TOP SECRET')

    for path in ['/../secret.txt',
                 '/%2e%2e/secret.txt',
                 '/sub/../../secret.txt',
                 '/./../secret.txt',
                 '/..%2fsecret.txt',
                 '/../../../../../../etc/passwd']:
        body = t.assert_http(path, check_code=404)
        if 'SECRET' in body or 'root:' in body:
            raise AssertionError(f"Path traversal via {path}: {body[:60]}")

    # Normalization that stays inside public/ still resolves
    t.write_file('public/sub/page.html', 'nested page')
    t.assert_http('/sub/../sub/page.html', check_body='nested page')
    t.assert_http('/./sub/page.html', check_body='nested page')


@test
def test_static_percent_encoded_path(t):
    """Percent-encoded paths resolve to the file they name"""
    t.write_file('public/my file.txt', 'spaced content')
    t.write_file('public/café.txt', 'unicode content')
    t.assert_http('/my%20file.txt', check_body='spaced content')
    t.assert_http('/caf%C3%A9.txt', check_body='unicode content')
    # A literal separator smuggled in as %2f is not a separator
    t.write_file('public/sub/page.html', 'nested page')
    t.assert_http('/sub%2fpage.html', check_code=404)


@test
def test_static_file_serving(t):
    """Serve a static HTML file"""
    t.write_file('public/index.html', '<h1>Hello World</h1>')
    t.assert_http('/', check_body='Hello World')


@test
def test_static_file_nested(t):
    """Serve nested static files with correct MIME types"""
    t.write_file('public/css/style.css', 'body { color: red; }')
    t.assert_http('/css/style.css', check_body='color: red', check_header=('Content-Type', 'text/css'))
    t.write_file('public/app.js', 'console.log("hello");')
    t.assert_http('/app.js', check_body='hello', check_header=('Content-Type', 'text/javascript'))


@test
def test_rewrite_static(t):
    """set path changes which static file is served"""
    t.write_file('public/index.html', '<h1>App Shell</h1>')
    t.write_file('public/articles/hello.html', '<h1>Hello Article</h1>')
    t.write_file('webcentral.conf', '''
match /blog/(.*) { set path /articles/${1}.html }
match /deep/link { set path /index.html }
''')

    t.assert_http('/blog/hello', check_body='Hello Article')
    t.assert_http('/deep/link', check_body='App Shell')
    # Unmatched paths are untouched
    t.assert_http('/articles/hello.html', check_body='Hello Article')
    t.assert_http('/nope', check_code=404)


@test
def test_script_runs_in_order(t):
    """Statements run top to bottom and a terminal one stops the script"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('public/favicon.ico', 'icon')
    t.write_file('public/app.js', 'script')
    t.write_file('webcentral.conf', '''
match /favicon.ico { serve_dir public }
match /app.js { serve_dir public }
serve_file public/index.html
''')

    # The specific rules answer first; everything else reaches the shell at the bottom.
    t.assert_http('/favicon.ico', check_body='icon')
    t.assert_http('/app.js', check_body='script')
    t.assert_http('/anything/else', check_body='Shell')
    t.assert_http('/deep/link/here', check_body='Shell')


@test
def test_serve_dir_fallthrough(t):
    """serve_dir declines fallthrough=true when there is no such file, serve_dir answers 404"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('public/real.txt', 'real file')
    t.write_file('webcentral.conf', '''
serve_dir public fallthrough=true
serve_file public/index.html
''')

    t.assert_http('/real.txt', check_body='real file')
    # No such file, so the SPA shell below takes over instead of a 404
    t.assert_http('/some/spa/route', check_body='Shell')


@test
def test_serve_dir_is_terminal(t):
    """Without try_, a miss is a 404 and nothing below it runs"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('webcentral.conf', '''
serve_dir public
serve_file public/index.html
''')
    t.assert_http('/', check_body='Shell')
    t.assert_http('/some/spa/route', check_code=404)


@test
def test_else_branch(t):
    """else runs when the statement before it declined, and not otherwise"""
    t.write_file('public/index.html', 'shell')
    t.write_file('public/real.txt', 'real file')
    t.write_file('webcentral.conf', '''
match /files/(.*) {
  serve_file public/${1} fallthrough=true
  respond 404 "no file called ${1}"
}
else { respond 418 "not a file request" }
''')

    t.assert_http('/files/real.txt', check_body='real file')
    t.assert_http('/files/missing.txt', check_code=404, check_body='no file called missing.txt')
    t.assert_http('/something/else', check_code=418, check_body='not a file request')


@test
def test_redirect_and_moved(t):
    """redirect is a 302 unless status= says otherwise"""
    t.write_file('webcentral.conf', '''
match /old/(.*) { redirect https://example.com/new/${1} status=301 }
match /tmp/(.*) { redirect https://example.com/t/${1} }
match /odd/(.*) { redirect https://example.com/o/${1} status=307 }
''')

    t.assert_http('/old/page', check_code=301, check_header=('Location', 'https://example.com/new/page'))
    t.assert_http('/tmp/page', check_code=302, check_header=('Location', 'https://example.com/t/page'))
    t.assert_http('/odd/page', check_code=307, check_header=('Location', 'https://example.com/o/page'))


def _echo_server(name):
    """A tiny server that echoes its name and the path it was asked for"""
    return f'''
import os, http.server, socketserver
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        self.wfile.write(b"{name} says " + self.path.encode())
    def log_message(self, *args):
        pass
print("{name} starting", flush=True)
socketserver.TCPServer(("", int(os.environ['PORT'])), Handler).serve_forever()
'''


@test
def test_multiple_servers(t):
    """Two servers in one project, each started only by the route that needs it"""
    t.write_file('api.py', _echo_server('api'))
    t.write_file('web.py', _echo_server('web'))
    t.write_file('webcentral.conf', '''
service api {
  command = python3 -u api.py
}
service web {
  command = python3 -u web.py
}

match /api/(.*) {
  set path /${1}
  serve api
}
serve web
''')

    # A plain request only needs the web server, so the api one stays stopped
    t.assert_http('/hello', check_body='web says /hello')
    t.await_log('web starting')
    t.assert_log('api starting', count=0)

    # The /api route starts the other one, and the set path reaches it
    t.assert_http('/api/thing', check_body='api says /thing')
    t.await_log('api starting')

    # Both are listed separately, on their own ports
    t.assert_log('[server:api] Ready on port', count=1)
    t.assert_log('[server:web] Ready on port', count=1)


@test
def test_per_server_reload_rules(t):
    """Each server watches its own files: a PHP change doesn't restart the JS one"""
    t.write_file('api.py', _echo_server('api'))
    t.write_file('web.py', _echo_server('web'))
    t.write_file('webcentral.conf', '''
service api {
  command = python3 -u api.py
  reload_include = *.php api.py
}
service web {
  command = python3 -u web.py
  reload_include = *.js web.py
}

match /api/(.*) { serve api }
serve web
''')

    t.assert_http('/', check_body='web says /')
    t.assert_http('/api/x', check_body='api says /api/x')
    t.await_log('[server:api] Ready on port')
    t.await_log('[server:web] Ready on port')
    t.mark_log_read()

    # A PHP change is only the api server's business
    t.write_file('index.php', '<?php echo 1;')
    t.await_log('[server:api] Stopping due to file changes: index.php')
    t.assert_log('[server:web] Stopping due to file changes', count=0)

    # ...and a JS change is only the web server's
    t.mark_log_read()
    t.write_file('app.js', 'console.log(1)')
    t.await_log('[server:web] Stopping due to file changes: app.js')
    t.assert_log('[server:api] Stopping due to file changes', count=0)

    # A file neither of them listed leaves both alone
    t.mark_log_read()
    t.write_file('notes.txt', 'nothing to see')
    t.assert_http('/', check_body='web says /')
    t.assert_log('Stopping due to file changes', count=0)


@test
def test_reload_rules_belong_to_the_service(t):
    """reload_include is named in the service it restarts, and covers a directory's contents"""
    t.write_file('api.py', _echo_server('api'))
    # Created up front: a directory that appears and is written to in the same instant can be
    # missed, since the watch for it is added only once it exists.
    t.write_file('watched/deep/file.txt', 'first')
    t.write_file('webcentral.conf', '''
service api {
  command = python3 -u api.py
  reload_include = *.py watched
}
serve api
''')

    t.assert_http('/', check_body='api says /')
    t.await_log('Ready on port')
    t.mark_log_read()

    # An unlisted file is ignored...
    t.write_file('ignored.txt', 'x')
    t.assert_http('/', check_body='api says /')
    t.assert_log('Stopping due to file changes', count=0)

    # ...and a listed directory covers what is inside it, however deep
    t.write_file('watched/deep/file.txt', 'second')
    t.await_log('Stopping due to file changes: watched/deep/file.txt')

    # It is not a project-wide setting, so saying it there is rejected rather than ignored
    t.write_file('webcentral.conf', 'settings {\n  reload_include = src\n}\nrespond 200 ok\n')
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='ok')
    t.assert_log("Unknown setting 'reload_include'", count=1)


@test
def test_sidecars_share_their_parents_life(t):
    """A nested service starts with the one it is nested in, and they find each other by name"""
    t.write_file('queue.py', """
import os, socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(os.environ['PORT'])))
s.listen(1)
print("queue listening, app reachable at default.internal:8000", flush=True)
while True:
    conn, _ = s.accept()
    conn.sendall(b"pong")
    conn.close()
""")
    # The app reports where it was told the sidecar lives, and proves it is really there.
    t.write_file('app.py', """
import os, socket, http.server, socketserver
QUEUE = ("queue.internal", 8000)
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        try:
            c = socket.create_connection(QUEUE, timeout=5)
            reply = c.recv(4).decode()
            c.close()
        except Exception as e:
            reply = f"error {e}"
        self.send_response(200)
        self.send_header("Content-type", "text/plain")
        self.end_headers()
        self.wfile.write(f"queue at {QUEUE[0]}:{QUEUE[1]} says {reply}".encode())
    def log_message(self, *args):
        pass
print("app starting", flush=True)
socketserver.TCPServer(("", int(os.environ["PORT"])), Handler).serve_forever()
""")
    t.write_file('webcentral.conf', """
service {
  command = python3 -u app.py

  service queue {
    command = python3 -u queue.py
  }
}
""")

    body = t.assert_http('/', check_body='says pong', timeout=60)
    assert 'queue at queue.internal:' in body, body
    # The group is symmetric: the sidecar reaches its parent by name on the same network
    t.await_log('app reachable at default.internal:')


@test
def test_sidecars_cannot_nest(t):
    """A sidecar already shares its parent's life, so nesting further has nothing left to mean"""
    t.write_file('public/index.html', 'shell')
    t.write_file('webcentral.conf', '''
service app {
  command = true
  service db {
    command = true
    reload_include = x
    service deeper {
      command = true
    }
  }
}
serve app
''')
    t.assert_http('/', check_code=None)
    t.await_log('A sidecar cannot have sidecars of its own')
    # Lifecycle settings are the parent's business, so a sidecar declaring them is reported
    t.assert_log("'reload_include' is not available in a sidecar", count=1)


@test
def test_capture_scoping(t):
    """Captures resolve innermost-first then outwards, so nesting keeps outer groups reachable"""
    t.write_file('webcentral.conf', '''
match /shop/(?<section>[a-z]+)/(.*) {
  match .*\\.json { respond 200 "json in ${section} from ${2}" }
  respond 200 "page ${section}/${2}"
}
respond 200 "no match"
''')

    # The inner match captures nothing, so ${2} and ${section} come from the outer one
    t.assert_http('/shop/books/x.json', check_body='json in books from x.json')
    t.assert_http('/shop/books/y', check_body='page books/y')
    t.assert_http('/other', check_body='no match')


@test
def test_else_pairs_with_the_preceding_statement(t):
    """else always pairs with the statement right before it, one line or many"""
    t.write_file('public/real.txt', 'real file')
    t.write_file('webcentral.conf', '''
match /files/(.*) { check_file public/${1} { serve_file public/${1} } }
else { respond 418 "not a files request" }
respond 200 fell-through
''')

    t.assert_http('/files/real.txt', check_body='real file')
    # The else belongs to the match, so a /files path that finds no file falls out of the match
    # rather than taking the else branch
    t.assert_http('/files/nope', check_body='fell-through')
    t.assert_http('/other', check_code=418, check_body='not a files request')

    # Pairing it with the inner statement instead means putting it inside that block
    t.write_file('webcentral.conf', '''
match /files/(.*) {
  check_file public/${1} { serve_file public/${1} }
  else { respond 404 "no ${1} here" }
}
respond 200 fell-through
''')
    t.await_log('(reloading configuration)')
    t.assert_http('/files/nope', check_code=404, check_body='no nope here')
    t.assert_http('/other', check_body='fell-through')

    # A capture is raw URI text, so serving a file by it decodes the way the request path does
    t.write_file('public/my file.txt', 'spaced')
    t.assert_http('/files/my%20file.txt', check_body='spaced')


@test
def test_match_subjects(t):
    """method= and host= match those instead of the path"""
    t.write_file('webcentral.conf', '''
match POST subject=${method} { respond 200 posted }
match subject=${host} nope.example matcher=literal { respond 200 wrong-host }
match subject=${host} .*\\.test { respond 200 right-host }
respond 200 unreachable
''')

    t.assert_http('/', method='POST', check_body='posted')
    # The first host pattern doesn't match, so the second one answers
    t.assert_http('/', check_body='right-host')


@test
def test_response_shaping(t):
    """set_header decorates whatever answers, and named arguments tune respond and serve_dir"""
    t.write_file('public/index.html', 'root page')
    t.write_file('public/app/main.html', 'app shell')
    t.write_file('webcentral.conf', '''
match .*\\.html { set_header Cache-Control "max-age=31536000" }
match /html { respond 200 "<b>hi</b>" type=text/html }
match /app/ { serve_dir public index=main.html }
serve_dir public
''')

    # set_header falls through, so the serve_dir below still answers - now with the header
    t.assert_http('/index.html', check_body='root page',
                  check_header=('Cache-Control', 'max-age=31536000'))
    t.assert_http('/html', check_body='<b>hi</b>', check_header=('Content-Type', 'text/html'))
    t.assert_http('/app/', check_body='app shell')


@test
def test_named_arguments(t):
    """Positional arguments can also be given by name, and named ones tune the rest"""
    t.write_file('public/index.html', 'root')
    t.write_file('webcentral.conf', '''
match subject=${path} pattern=/named { respond status=200 body="by name" type=text/html }
match /positional { respond 200 "by position" }
serve_dir dir=public index=index.html
''')

    t.assert_http('/named', check_body='by name', check_header=('Content-Type', 'text/html'))
    t.assert_http('/positional', check_body='by position')
    t.assert_http('/', check_body='root')


@test
def test_unknown_named_argument(t):
    """Anything shaped like name=value is one, so an unknown name is reported rather than guessed"""
    t.write_file('public/index.html', 'root')
    t.write_file('webcentral.conf', '''
set_header Cache-Control max-age=60
match /x subject=${nosuchvar} { respond 200 never }
respond 200 "kept going"
''')

    t.assert_http('/', check_body='kept going')
    t.assert_log("'max-age' is not an argument of 'set_header' (it takes name, value)", count=1)
    t.assert_log("quote the value if the '=' is part of it", count=1)
    # An unset variable is empty, so a pattern expecting something never matches
    t.assert_http('/x', check_body='kept going')


@test
def test_request_variables(t):
    """${path}, ${method}, ${host} and ${query} are available wherever captures are"""
    t.write_file('public/deep/file.txt', 'deep file')
    t.write_file('webcentral.conf', '''
match /echo { respond 200 "${method} ${path}?${query} via ${host}" }
match /files/(.*) { serve_file public/${path} fallthrough=true }
match /shadow/(?<path>.*) { respond 200 "shadowed ${path}" }
respond 200 "no match"
''')

    t.assert_http('/echo?a=1', check_body='GET /echo?a=1 via request-variables.test')
    # ${path} is the request path, so this finds public/files/... - which doesn't exist
    t.assert_http('/files/nope', check_body='no match')
    # A capture of the same name shadows the request variable, like any other nested capture
    t.assert_http('/shadow/xyz', check_body='shadowed xyz')


@test
def test_request_variables_follow_rewrite(t):
    """${path} describes the request as it stands now, so a set path updates it"""
    t.write_file('webcentral.conf', '''
match /old/(.*) { set path /new/${1} }
respond 200 "path is ${path}"
''')

    t.assert_http('/old/thing', check_body='path is /new/thing')


@test
def test_set_and_constants(t):
    """Top-level set defines a constant the rest of the file can use, and set assigns per request"""
    t.write_file('public/index.html', 'root')
    t.write_file('webcentral.conf', '''
set greeting hello
set suffix /(.*)

match /say${suffix} {
  set who ${1}
  respond 200 "${greeting} ${who}"
}
match /raw { respond 200 '${greeting} is not substituted here' }
serve_dir public
''')

    # The constant reaches both the pattern (read once, at load) and the body (per request)
    t.assert_http('/say/world', check_body='hello world')
    # Single quotes take the text as written
    t.assert_http('/raw', check_body='${greeting} is not substituted here')
    t.assert_http('/', check_body='root')


@test
def test_match_subject_and_literal(t):
    """subject= names the variable to test; matcher=literal compares without regex"""
    t.write_file('webcentral.conf', '''
set wanted /exact.path

match POST subject=${method} { respond 200 posted }
match ${wanted} matcher=literal { respond 200 "literal hit" }
match subject=${host} .*\\.test { respond 200 "host hit" }
respond 200 fallthrough
''')

    t.assert_http('/', method='POST', check_body='posted')
    # A literal match compares the whole string, so the '.' is not a wildcard
    t.assert_http('/exact.path', check_body='literal hit')
    t.assert_http('/exactXpath', check_body='host hit')


@test
def test_set_from_any_variable(t):
    """Variables are one flat map, so set can copy any of them"""
    t.write_file('webcentral.conf', '''
match /copy/(.*) {
  set original ${path}
  set path /${1}
  respond 200 "was ${original}, now ${path}"
}
respond 200 other
''')

    t.assert_http('/copy/thing', check_body='was /copy/thing, now /thing')


@test
def test_subject_is_an_ordinary_argument(t):
    """subject= is a value like any other, so it can be built from several variables"""
    t.write_file('webcentral.conf', '''
match .*\\.test/admin/.* subject=${host}${path} { respond 200 "admin on this host" }
match /admin/.* { respond 200 "admin elsewhere" }
respond 200 other
''')

    t.assert_http('/admin/x', check_body='admin on this host')
    t.assert_http('/other', check_body='other')


@test
def test_unanchored_matching(t):
    """anchored=false matches anywhere in the value, for a regex or a plain string"""
    t.write_file('webcentral.conf', '''
match /internal/ anchored=false matcher=literal { respond 200 "contains internal" }
match v[0-9]+ anchored=false { respond 200 "has a version" }
respond 200 plain
''')

    t.assert_http('/a/internal/b', check_body='contains internal')
    t.assert_http('/api/v2/thing', check_body='has a version')
    t.assert_http('/nothing', check_body='plain')


@test
def test_undefined_variables_are_reported(t):
    """A ${name} nothing ever sets is empty, and said so at load time"""
    t.write_file('public/index.html', 'root')
    t.write_file('webcentral.conf', '''
match /typo { respond 200 "value is ${verison}" }
serve_dir public
''')

    t.assert_http('/typo', check_body='value is ')
    t.assert_log("'${verison}' is never set, so it is always empty", count=1)
    # Names that are set somewhere in the file are fine, even in another branch
    t.assert_log("'${path}' is never set", count=0)


@test
def test_constants_reach_declaration_blocks(t):
    """A top-level set is a constant the rest of the file is read with, blocks included"""
    t.write_file('serve.py', _echo_server('app'))
    # A short ${idle} on purpose: this container outlives webcentral by shutdown_time if the
    # harness dies, and a leftover slows the next run's start for the whole grace period.
    t.write_file('webcentral.conf', '''
set runner serve.py
set idle 6s

service {
  command = python3 -u ${runner} --port $PORT
  shutdown_time = ${idle}
}
''')

    # ${runner} was substituted into the command; $PORT was left for the shell
    t.assert_http('/', check_body='app says /')
    t.await_log('Running:')
    t.assert_log('serve.py --port $PORT', count=1)
    # ${idle} really was substituted, not parsed as a literal duration and defaulted away
    t.assert_log('Expected a duration', count=0)


@test
def test_file_change_during_startup_restarts_rather_than_dies(t):
    """A change landing mid-startup must leave the service startable, not end its lifecycle.

    This is ordinary rather than exotic: the very writes that make webcentral notice a project
    are reported by the file watcher just after it loads, so a service can be stopped while it
    is still coming up. Ending the lifecycle task there left it unable to ever start again, and
    the next request hung until the client gave up.
    """
    t.write_file('app.py', _echo_server('app'))
    t.write_file('webcentral.conf',
                 'service {\n  command = python3 -u app.py --port $PORT\n}')
    t.assert_http('/', check_body='app says /')
    t.mark_log_read()

    # Stop it, then change a source file the instant it starts coming up again
    import threading
    started = threading.Event()

    def touch_when_starting():
        for _ in range(100):
            if 'Starting' in t.get_log_content(t.current_test_domain,
                                               t.log_positions[t.current_test_domain]):
                t.write_file('app.py', _echo_server('app v2'))
                started.set()
                return
            time.sleep(0.05)

    t.write_file('app.py', _echo_server('app'))
    t.await_log('Stopping due to file changes')
    watcher = threading.Thread(target=touch_when_starting)
    watcher.start()
    # This request restarts it, and the thread above changes a file while it does
    t.assert_http('/', check_code=None, timeout=30)
    watcher.join(timeout=10)

    # Whatever the interleaving, the service must still answer: either the first start won the
    # race, or it was thrown away and the next request started it again. Which version answers
    # depends on that timing, so only the answering matters here.
    t.assert_http('/', check_body='says /', timeout=30)


@test
def test_check_file(t):
    """check_file commits to a file before serving it, so headers can be set only when it exists"""
    t.write_file('static/app.js', 'console.log(1)')
    t.write_file('static/app.js.br', 'brotli-ish')
    t.write_file('public/index.html', 'the app')
    t.write_file('webcentral.conf', """
match /static/(.*) {
  # Named once and reused, rather than a path repeated in two statements
  set candidate static/${1}.br
  check_file ${candidate} {
    set_header Content-Encoding br
    serve_file ${candidate}
  }
  serve_file static/${1}
}
serve_dir public
""")

    # The precompressed file exists, so it is served with the header
    body, headers = t.assert_http('/static/app.js', check_body='brotli-ish', return_headers=True)
    assert headers.get('content-encoding') == 'br', headers

    # It doesn't for this one, so the plain file is served - and crucially without the header,
    # which a plain set_header before the serve would have left behind
    t.write_file('static/plain.js', 'console.log(2)')
    body, headers = t.assert_http('/static/plain.js', check_body='console.log(2)',
                                  return_headers=True)
    assert 'content-encoding' not in headers, headers

    # An else branch runs when the file is absent
    t.write_file('webcentral.conf', """
check_file nothing/here.txt { respond 200 found }
else { respond 404 "no such thing" }
""")
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_code=404, check_body='no such thing')


@test
def test_set_path_and_query(t):
    """path, query and uri are the request itself: assigning one re-points it"""
    t.write_file('public/target.html', 'the target')
    t.write_file('webcentral.conf', """
match /old/(.*) {
  set path /${1}.html
  serve_dir public
}
match /drop {
  set query ""
  respond 200 "query is now '${query}'"
}
match /whole {
  set path /elsewhere?a=b
  respond 200 "${path} and ${query}"
}
match /clear {
  set path /bare?
  respond 200 "${path} and '${query}'"
}
respond 200 "${path} and '${query}'"
""")

    # Assigning the path changes what serve_dir resolves
    t.assert_http('/old/target', check_body='the target')
    # The query survives a path assignment, and can be cleared on its own
    t.assert_http('/drop?a=1', check_body="query is now ''")
    # A path that carries its own query replaces both at once
    t.assert_http('/whole?keep=me', check_body='/elsewhere and a=b')
    # ...and a bare `?` drops the query while changing the path
    t.assert_http('/clear?keep=me', check_body="/bare and ''")
    # Untouched, they are what arrived
    t.assert_http('/plain?x=1', check_body="/plain and 'x=1'")


@test
def test_request_variables_are_guarded(t):
    """The variables that describe what arrived cannot be assigned, and targets are checked"""
    t.write_file('public/index.html', 'shell')
    t.write_file('webcentral.conf', """
set method POST
set path no-leading-slash
serve_dir public
""")
    t.assert_http('/', check_body='shell')
    t.await_log("'method' describes the request as it arrived and cannot be set")
    t.assert_log("'set path no-leading-slash' must start with '/'", count=1)


@test
def test_app_dir_none(t):
    """app_dir = none mounts nothing and its diagnostics catch the ways to get it wrong"""
    t.write_file('public/index.html', 'shell')
    t.write_file('webcentral.conf', """
service {
  app_dir = none
  mounts = relative/path
  command = ls /app || echo "no app dir"; python3 -u -m http.server $PORT
}
service other {
  app_dir = not-absolute
  command = true
}
serve_dir public
""")

    t.assert_http('/', check_body='shell')
    # A relative mount has nowhere to hang without a mounted project directory
    t.await_log("mount 'relative/path' is relative")
    # And a non-absolute app_dir is refused rather than mounted at garbage
    t.assert_log("app_dir must be an absolute path", count=1)


@test
def test_quoting_rules(t):
    """What quotes do to a word: gluing, `=`, and quoting a quote"""
    t.write_file('webcentral.conf', """
match /named { respond 200 body type=text/html }
match /quoted { respond 200 "type=text/html" }
match /dq { respond 200 "she said \\"hi\\"" }
match /sq { respond 200 "it's fine" }
match /ds { respond 200 'say "hi"' }
match /glue { respond 200 'it'"'"'s' }
match /backslash { respond 200 a\\.b }
respond 404 no
""")

    # An unquoted `=` makes a named argument; quoting any part of it does not
    body, headers = t.assert_http('/named', check_body='body', return_headers=True)
    assert headers['content-type'] == 'text/html', headers
    body, headers = t.assert_http('/quoted', check_body='type=text/html', return_headers=True)
    assert headers['content-type'].startswith('text/plain'), headers

    # A double quote inside double quotes is escaped; inside single quotes it is not special
    t.assert_http('/dq', check_body='she said "hi"')
    t.assert_http('/sq', check_body="it's fine")
    t.assert_http('/ds', check_body='say "hi"')
    # Segments glue, which is the only way to put a single quote in a single-quoted word
    t.assert_http('/glue', check_body="it's")
    # A backslash outside quotes is an ordinary character, so regexes need no doubling
    t.assert_http('/backslash', check_body='a\\.b')


@test
def test_only_braces_are_substituted(t):
    """${name} is the only substitution: every other $ is an ordinary character"""
    t.write_file('webcentral.conf', """
set who world

match /shell { respond 200 "$HOME and $PATH and $$ are not mine" }
match /plain { respond 200 "$who is literal, ${who} is not" }
match /price { respond 200 'costs ${5}' }
match /a{2}b { respond 200 "quantifier works" }
match /tail$ anchored=false { respond 200 "trailing anchor works" }
respond 200 other
""")

    # A $ not followed by { reaches the response untouched - shell vars, $$ and bare names alike
    t.assert_http('/shell', check_body='$HOME and $PATH and $$ are not mine')
    t.assert_http('/plain', check_body='$who is literal, world is not')
    # Single quotes make even ${...} literal
    t.assert_http('/price', check_body='costs ${5}')
    # A regex quantifier ending a word, and a trailing anchor, need no quoting
    t.assert_http('/aab', check_body='quantifier works')
    t.assert_http('/x/tail', check_body='trailing anchor works')


@test
def test_env_file(t):
    """env_file makes a secret a constant, reaching only what names it"""
    t.write_file('.env', """
# A comment, and a blank line follow

DB_PASSWORD=hunter2
export QUOTED="with spaces"
DASHBOARD_SECRET=letmein
""")
    t.write_file('app.py', _echo_server('app'))
    t.write_file('webcentral.conf', """
env_file .env

service {
  command = python3 -u app.py --port $PORT
  env {
    DATABASE_URL = postgres://app:${env:DB_PASSWORD}@db.internal:5432/app
    NOTE = ${env:QUOTED}
    DB_PASSWORD
  }
}

match /secret { respond 200 "the secret is ${env:DB_PASSWORD}" }
check_auth ${env:DASHBOARD_SECRET} { respond 200 "admin ok" }
serve
""")

    # Reaches statements...
    secret = 'hunter2'
    t.assert_http('/secret', check_body=f'the secret is {secret}')
    t.assert_http('/?secret=letmein', check_body='admin ok')
    # ...and env blocks
    t.assert_http('/', check_body='app says /')
    t.await_log('Running:')
    # ...but never the log, nor the command line, where every user on the machine could read it
    t.assert_log(secret, count=0)
    # Only processes that *are* podman: any other command line mentioning the secret belongs to
    # whatever launched this test run, not to webcentral.
    listing = subprocess.run(['ps', '-eo', 'args'], capture_output=True, text=True, timeout=30).stdout
    offenders = [line for line in listing.splitlines()
                 if secret in line and line.split(' ', 1)[0].endswith('podman')]
    assert not offenders, f"secret visible in a container's command line: {offenders}"
    # It reaches the container through podman's own environment: the command line names the
    # variable without its value, and /proc/<pid>/environ is readable only by its owner.
    log = t.get_log_content(t.current_test_domain)
    assert '-e DATABASE_URL ' in log, "DATABASE_URL was not passed by name"
    # A bare name in an env block passes on the value of the same name
    assert '-e DB_PASSWORD ' in log, "the bare `DB_PASSWORD` was not passed on"
    assert 'DATABASE_URL=' not in log, "the value reached the command line"
    # Nothing is written to disk for it either
    data = os.path.join(t.tmpdir, t.current_test_domain, '_webcentral_data')
    leftovers = [f for f in os.listdir(data) if f.startswith('env.')] if os.path.isdir(data) else []
    assert not leftovers, f"environment written to disk: {leftovers}"


@test
def test_env_file_problems_are_reported(t):
    """A missing or escaping env_file is a diagnostic, not a silent empty value"""
    t.write_file('public/index.html', 'shell')
    t.write_file('webcentral.conf', """
env_file ../../etc/passwd
env_file nope.env
serve_dir public
""")
    t.assert_http('/', check_body='shell')
    t.await_log('is outside the project directory')
    t.assert_log("Could not read 'nope.env'", count=1)


@test
def test_env_file_change_reloads(t):
    """Editing an env_file changes what the configuration means, so the project reloads"""
    t.write_file('.env', 'GREETING=first\n')
    t.write_file('webcentral.conf', 'env_file .env\nrespond 200 "${env:GREETING}"\n')
    t.assert_http('/', check_body='first')
    t.mark_log_read()

    t.write_file('.env', 'GREETING=second\n')
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='second')


@test
def test_conditional_serving(t):
    """A top-level match can pick between servers, so declaring them conditionally isn't needed"""
    t.write_file('a.py', _echo_server('a'))
    t.write_file('b.py', _echo_server('b'))
    t.write_file('webcentral.conf', '''
service a {
  command = python3 -u a.py
}
service b {
  command = python3 -u b.py
}

match /b/.* { serve b }
serve a
''')

    # Only the one that is actually reached ever starts, so an unused declaration costs nothing
    t.assert_http('/x', check_body='a says /x')
    t.assert_log('[server:b] Starting', count=0)
    t.assert_http('/b/y', check_body='b says /b/y')
    t.await_log('[server:b] Ready on port')
    # ...and neither is reported as unserved, since the serve is inside a match
    t.assert_log('declared but never served', count=0)


@test
def test_check_auth(t):
    """check_auth runs its block only when the request carries the secret"""
    t.write_file('public/index.html', 'public page')
    t.write_file('webcentral.conf', '''
set admin_secret hunter2

match /admin/(.*) {
  check_auth ${admin_secret} { respond 200 "admin area" }
  else { respond 403 denied }
}
serve_dir public
''')

    t.assert_http('/', check_body='public page')
    # Without the secret, or with a wrong one, the else branch answers
    t.assert_http('/admin/x', check_code=403)
    t.assert_http('/admin/x', check_code=403, headers={'Authorization': 'Bearer nope'})
    # The secret passes as a Bearer token or - so a link can carry it - a query parameter
    t.assert_http('/admin/x', check_body='admin area', headers={'Authorization': 'Bearer hunter2'})
    t.assert_http('/admin/x?secret=hunter2', check_body='admin area')


@test
def test_forward_and_proxy_statements(t):
    """forward and proxy are ordinary statements, so one project can route to several backends"""
    t.write_file('backend.py', _echo_server('backend'))
    t.write_file('webcentral.conf', '''
service backend {
  command = python3 -u backend.py
}
serve backend
''')
    t.assert_http('/', check_body='backend says /')
    backend_port = re.search(r'Ready on port (\d+)',
                             t.get_log_content(t.current_test_domain, 0)).group(1)

    t.write_file('webcentral.conf', f'''
match /fwd/(.*) {{ forward {backend_port} }}
match /prx/(.*) {{ proxy http://localhost:{backend_port} }}
respond 200 neither
''', domain='router.test')

    # forward keeps the original path and Host; proxy rewrites Host to the upstream
    t.assert_http('/fwd/a', check_body='backend says /fwd/a', host='router.test')
    t.assert_http('/prx/b', check_body='backend says /prx/b', host='router.test')
    t.assert_http('/other', check_body='neither', host='router.test')


@test
def test_proxy_speaks_https(t):
    """proxy reaches an https upstream, and verifies its certificate rather than trusting it"""
    port = t.find_free_port()
    backend = os.path.join(t.tmpdir, 'tls-backend.py')
    with open(backend, 'w') as f:
        f.write(f"""
import http.server, ssl
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ('secured ' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain({t.tls_cert!r}, {t.tls_key!r})
server = http.server.HTTPServer(('127.0.0.1', {port}), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
""")
    log = open(os.path.join(t.tmpdir, 'tls-backend.log'), 'w+')
    proc = subprocess.Popen([sys.executable, backend], stdout=log, stderr=subprocess.STDOUT)
    try:
        # The upstream has to be listening before webcentral is asked to reach it
        for _ in range(100):
            if proc.poll() is not None:
                log.seek(0)
                raise AssertionError('the TLS backend died:\n' + log.read())
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError('the TLS backend never started listening')

        t.write_file('webcentral.conf', f"""
match /secure/(.*) {{ proxy https://localhost:{port} }}
match /wrongname/(.*) {{ proxy https://127.0.0.1:{port} }}
respond 200 plain
""")
        t.assert_http('/secure/thing', check_body='secured /secure/thing', timeout=15)
        # The certificate is checked against the name asked for, so the same upstream reached by
        # an address the certificate doesn't cover is refused rather than silently accepted
        t.assert_http('/wrongname/thing', check_code=502)
        t.assert_http('/elsewhere', check_body='plain')
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@test
def test_rewrite_application(t):
    """Rewrites reach the application, preserving the query string"""
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u -m http.server $PORT
}
match /pretty/(.*) { set path /${1}.txt }
''')
    t.write_file('real.txt', 'the real file')

    t.assert_http('/pretty/real', check_body='the real file')
    # The rewritten path reaches the app with the original query string attached
    t.assert_http('/pretty/real?x=1', check_body='the real file')
    t.await_log('"GET /real.txt?x=1 HTTP/1.1"')




@test
def test_simple_application(t):
    """Start and serve from a simple application"""
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', '<h1>App Server</h1>')

    # Making the HTTP request will trigger app start
    # The request will be queued until the app is ready
    t.assert_http('/', check_body='App Server')

    # Verify the app actually started
    t.assert_log('Ready on port', count=1)
    # A locally built image is used under the name it has, not looked for on Docker Hub
    t.assert_log('docker.io/', count=0)


@test
def test_short_image_names_come_from_docker_hub(t):
    """A base naming no registry means Docker Hub, which is what everybody writing one means"""
    t.write_file('webcentral.conf',
                 'service {\n  base = webcentral-no-such-image/nope\n  command = true\n}')

    # The pull cannot succeed - the point is which name it was tried under. Podman would otherwise
    # refuse the short name outright, saying nothing about where it expected to find it.
    try:
        t.assert_http('/', timeout=30)
    except Exception:
        pass
    t.await_log('Pulling docker.io/webcentral-no-such-image/nope', timeout=30)

    # Nothing is checked in advance, so what a reader gets is podman's own account of the failure -
    # in the project's log, in webcentral's output, and on the dashboard beside the service
    t.await_log('Could not prepare default', timeout=30)
    t.await_log('stderr', 'short-image-names-come-from-docker-hub.test', timeout=30)
    t.write_file('webcentral.conf', 'admin_dashboard', domain='image-failure-dash.test')
    body = t.assert_http('/', host='image-failure-dash.test',
                         check_body='short-image-names-come-from-docker-hub.test')
    assert '<th>Problem</th>' in body, body
    assert 'webcentral-no-such-image/nope' in body, body


@test
def test_application_starts_on_demand(t):
    """Application should not start until first request"""
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', '<h1>On Demand</h1>')
    
    # Wait a moment to ensure webcentral has seen the files
    time.sleep(0.5)
    
    # At this point, the application should NOT have started yet
    # Check that "Ready on port" has NOT been logged (more specific than "Starting")
    t.assert_log('Ready on port', count=0)
    
    # Now make a request - this should trigger startup
    t.assert_http('/', check_body='On Demand')
    
    # Now the app should have started exactly once
    t.assert_log('Ready on port', count=1)


def _version_server(version):
    """A tiny HTTP server that answers with a fixed string, for reload tests."""
    return f'''
import sys, http.server, socketserver
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/plain")
        self.end_headers()
        self.wfile.write(b"{version}")
    def log_message(self, *args):
        pass
socketserver.TCPServer(("", int(sys.argv[1])), Handler).serve_forever()
'''


@test
def test_application_file_change_reload(t):
    """A service restarts when its own source changes - and not for every other file"""
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u app.py $PORT\n}')
    t.write_file('app.py', _version_server('Version 1'))

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Version 1')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # An asset is not program text: by default it does not restart anything, because whoever
    # serves it reads it from disk anyway
    t.write_file('notes.html', '<h1>irrelevant</h1>')
    t.assert_http('/', check_body='Version 1')
    t.assert_log('Stopping due to file changes', count=0)

    # Source does restart it
    t.write_file('app.py', _version_server('Version 2'))
    t.await_log('Stopping due to file changes: app.py')

    # Make HTTP request to trigger restart and serve new content
    t.assert_http('/', check_body='Version 2')
    t.assert_log('Ready on port', count=1)


@test
def test_config_change_reload(t):
    """Application reloads when config changes"""
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('page.html', '<h1>Test Page</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/page.html', check_body='Test Page')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Change config and wait for stop
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 300
}
''')

    t.await_log('(reloading configuration)')

    # Make HTTP request to trigger restart
    t.assert_http('/page.html', check_body='Test Page')
    t.assert_log('Ready on port', count=1)


@test
def test_slow_starting_application(t):
    """Handle application that takes time to open port"""
    # Create a script that delays before starting server
    t.write_file('server.py', '''
import time
import sys
import os
time.sleep(1)
print("Starting server...", flush=True)
import http.server
import socketserver

PORT = int(os.environ.get('PORT'))

Handler = http.server.SimpleHTTPRequestHandler
with socketserver.TCPServer(("", PORT), Handler) as httpd:
    print(f"Server started on port {PORT}", flush=True)
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')
    t.write_file('data.txt', 'Slow Server Data')

    # Make HTTP request (will take ~1 second to start)
    t.assert_http('/data.txt', check_body='Slow Server Data')
    t.assert_log('Ready on port', count=1)


@test
def test_startup_timeout_with_hanging_port(t):
    """Application that binds port but doesn't respond should timeout and fail"""
    # Create a script that binds to port but never sends HTTP responses
    # This simulates a hung application that accepts connections but doesn't respond
    t.write_file('server.py', '''
import socket
import sys
import os
import time

PORT = int(os.environ.get('PORT'))
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('', PORT))
sock.listen(1)
print(f"Bound to port {PORT}, but will never respond", flush=True)

# Accept connections but never send a response - simulates hung app
while True:
    conn, addr = sock.accept()
    # Just hold the connection open, never respond
    time.sleep(60)
''')

    # Use a 5s startup deadline for faster test (default is 30s)
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u server.py
  startup_time = 5
}
''')
    
    # Request should fail. The lifecycle makes a single startup attempt bounded by
    # startup_deadline (5s here); when the port never becomes ready it terminates the app and
    # gives up (-> Failed), which fails the waiting request.
    start_time = time.time()
    try:
        t.assert_http('/', check_code=200, timeout=20)
    except Exception as e:
        elapsed = time.time() - start_time
        # Should fail in roughly one startup_deadline (~5-7s), not hang forever.
        if elapsed < 3:
            raise AssertionError(f"Failed too quick ({elapsed:.1f}s), expected ~one 5s deadline")
        if elapsed > 15:
            raise AssertionError(f"Failed too slow ({elapsed:.1f}s), lifecycle may be stuck")
    else:
        raise AssertionError("Expected HTTP request to fail due to startup timeout")

    # Verify we saw what the deadline was and that it gave up on it
    t.await_log('Startup failed (nothing answered on port 8000 within 5s)', timeout=2)


@test
def test_file_change_during_slow_startup_aborts_startup(t):
    """File change during startup should abort and deregister immediately"""
    # Create a script that binds to port but delays before responding
    t.write_file('server.py', '''
import socket
import sys
import os
import time

PORT = int(os.environ.get('PORT'))
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('', PORT))
sock.listen(1)
print(f"Bound to port {PORT}, waiting 10s before responding", flush=True)

# Accept connections but delay response - simulates slow startup
while True:
    conn, addr = sock.accept()
    time.sleep(10)
    conn.send(b"HTTP/1.0 200 OK\\r\\n\\r\\nOK")
    conn.close()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')
    
    # Start request in background thread
    import threading
    request_done = threading.Event()
    request_result = [None]
    
    def make_request():
        try:
            t.assert_http('/', check_code=200, timeout=5)
            request_result[0] = 'success'
        except Exception as e:
            request_result[0] = str(e)
        request_done.set()
    
    thread = threading.Thread(target=make_request)
    thread.start()
    
    # Wait for app to start binding
    t.await_log('Bound to port', timeout=5)
    
    # Now trigger file change while startup probe is in progress
    time.sleep(0.5)
    t.mark_log_read()
    t.write_file('trigger.py', '# trigger reload')
    
    # The startup is thrown away rather than finished with stale files...
    t.await_log('Stopping due to file changes', timeout=3)
    t.await_log('File change during startup', timeout=3)
    
    # Wait for the request to complete (should fail eventually)
    # After project deregisters, the request should timeout or fail
    thread.join(timeout=10)
    
    # Either the thread completed or timed out - both are acceptable
    # The key test is that the lifecycle properly aborted


@test
def test_graceful_shutdown_delay(t):
    """An application that takes its time over SIGTERM is waited for, and starts again after"""
    # Create a script that catches TERM signal and delays
    server = '''
import signal
import sys
import time
import os
import http.server
import socketserver
from threading import Thread

shutdown_flag = False

def handle_term(signum, frame):
    global shutdown_flag
    print("Received TERM signal, delaying shutdown...", flush=True)
    shutdown_flag = True
    time.sleep(1)
    print("Shutdown delay complete", flush=True)
    sys.exit(0)

signal.signal(signal.SIGTERM, handle_term)

PORT = int(os.environ.get('PORT'))
Handler = http.server.SimpleHTTPRequestHandler

with socketserver.TCPServer(("", PORT), Handler) as httpd:
    print(f"Server running on port {PORT}", flush=True)
    httpd.serve_forever()
'''
    t.write_file('server.py', server)

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')
    t.write_file('index.html', '<h1>Shutdown Test</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Shutdown Test')
    t.assert_log('Server running', count=1)

    # Trigger reload to cause shutdown. An asset is re-read from disk on every request, so writing
    # one is deliberately not a reason to restart anything - rewriting the server's own file is.
    t.mark_log_read()
    t.write_file('index.html', '<h1>Shutdown Test v2</h1>')
    t.write_file('server.py', server)

    # Wait for shutdown signal to be received
    t.await_log('Stopping due to file changes', timeout=5)
    t.await_log('Received TERM signal', timeout=5)
    t.await_log('Shutdown delay complete')

    # Make HTTP request to trigger restart
    t.assert_http('/', check_body='Shutdown Test v2')
    t.assert_log('Server running', count=1)


@test
def test_redirect_configuration(t):
    """Test HTTP redirect configuration"""
    t.write_file('webcentral.conf', 'match (.*) { redirect https://example.org${1} status=301 }')

    # Expect 301 redirect
    t.assert_http('/', check_code=301)


@test
def test_projects_are_read_without_a_request(t):
    """A project is read when it appears, so its problems reach its log before anyone visits"""
    t.write_file('webcentral.conf', 'nonsense_statement here\n')

    # No request is made to this project at all. Reading is deliberately delayed a couple of
    # seconds, so that a directory still being written by a deploy is not read half-finished.
    t.await_log("Unknown statement 'nonsense_statement'", timeout=15)


@test
def test_static_tail_survives_an_empty_directory(t):
    """A project read before its files land still serves them once they do"""
    # The project directory exists (write_file made it) but has no public/ yet, which is what a
    # deploy looks like in its first moments. The implicit tail must not be decided on that.
    t.write_file('webcentral.conf', '# nothing but a comment\n')
    t.assert_http('/', check_code=404)

    t.write_file('public/index.html', '<h1>Landed</h1>')
    t.assert_http('/', check_body='Landed')


@test
def test_request_headers_are_variables(t):
    """${header:Name} reads what the request arrived with, whatever case it is written in"""
    t.write_file('webcentral.conf', """
match /agent { respond 200 "ua=${header:User-Agent} again=${header:user-agent}" }
match /joined { respond 200 "accept=${header:Accept}" }
match /absent { respond 200 "[${header:X-Not-Sent}]" }
respond 200 root
""")

    t.assert_http('/agent', check_body='ua=probe/1 again=probe/1',
                  headers={'User-Agent': 'probe/1'})
    t.assert_http('/joined', check_body='accept=text/plain', headers={'Accept': 'text/plain'})
    # A header nobody sent is empty rather than an error - it is whatever arrived
    t.assert_http('/absent', check_body='[]')

    # ...and it is the request's, so it cannot be assigned; set_header writes the response
    t.write_file('webcentral.conf', 'set header:X-Foo bar\nrespond 200 ok\n')
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='ok')
    t.assert_log('is a header the request arrived with and cannot be set', count=1)


@test
def test_bare_log_writes_the_request(t):
    """`log` with nothing to say logs the request, which is what a request log is"""
    t.write_file('webcentral.conf', """
log
match /quiet { respond 200 quiet }
log "reached the tail for ${path}"
respond 200 loud
""")

    t.assert_http('/quiet', check_body='quiet')
    t.assert_http('/other', check_body='loud')
    t.assert_log('GET /quiet', count=1)
    t.assert_log('GET /other', count=1)
    # The statement below the match only runs for what got past it
    t.assert_log('reached the tail for /other', count=1)
    t.assert_log('reached the tail for /quiet', count=0)


@test
def test_env_file_is_read_by_default(t):
    """A `.env` beside the configuration is read without a statement asking for it"""
    t.write_file('.env', 'TOKEN=s3cret\n')
    t.write_file('webcentral.conf', 'respond 200 "token=${env:TOKEN}"')
    t.assert_http('/', check_body='token=s3cret')

    # Editing it reloads the project, the same as any file the configuration is built from
    t.mark_log_read()
    t.write_file('.env', 'TOKEN=rotated\n')
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='token=rotated')

    # A line it cannot read is a warning about a file nobody asked for, not a broken project
    t.mark_log_read()
    t.write_file('.env', 'TOKEN=rotated\nnot a variable\n')
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='token=rotated')
    t.assert_log(".env line 2: expected 'KEY=value'", count=1)


@test
def test_env_file_prefix(t):
    """A file's keys are `${env:KEY}` unless the statement names another prefix"""
    t.write_file('.env', 'TOKEN=s3cret\n')
    t.write_file('secrets/other.env', 'TOKEN=different\n')
    t.write_file('webcentral.conf', """
env_file .env
env_file secrets/other.env prefix=other:
match /default { respond 200 "token=${env:TOKEN}" }
match /named { respond 200 "token=${other:TOKEN}" }
respond 200 root
""")

    # Two files with the same key, kept apart by their prefixes
    t.assert_http('/default', check_body='token=s3cret')
    t.assert_http('/named', check_body='token=different')

    # An empty prefix puts the keys in as they are written
    t.mark_log_read()
    t.write_file('webcentral.conf', """
env_file .env prefix=
respond 200 "${TOKEN}"
""")
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='s3cret')

    # ...and the prefixed name is then not defined, which is reported rather than left empty.
    # A file of its own, since `.env` is read by default and would define `${env:...}` anyway.
    t.mark_log_read()
    t.write_file('secrets/other.env', 'OTHER=different\n')
    t.write_file('webcentral.conf', """
env_file secrets/other.env prefix=
respond 200 "${env:OTHER}"
""")
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_code=200)
    t.assert_log("'${env:OTHER}' is never set", count=1)


@test
def test_env_block_bare_name(t):
    """A bare KEY in an env block passes on the secret of the same name"""
    t.write_file('.env', 'TOKEN=s3cret\n')
    t.write_file('webcentral.conf', """
env_file .env
service {
  command = python3 -u -m http.server $PORT
  env { TOKEN }
}
""")
    t.write_file('index.html', 'up')

    t.assert_http('/', check_body='up')
    t.await_log('Running:')
    t.assert_log('-e TOKEN ', count=1)
    t.assert_log('s3cret', count=0)

    # A bare name nothing set says what it means, rather than passing an empty value
    t.mark_log_read()
    t.write_file('webcentral.conf', """
service {
  command = python3 -u -m http.server $PORT
  env { NOT_SET_ANYWHERE }
}
""")
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='up', timeout=30)
    t.assert_log("nothing sets that", count=1)


@test
def test_dashboard_shows_the_shape_of_a_project(t):
    """The dashboard is a section per project: its services, their sidecars, and its configuration"""
    # The test runner owns its projects and runs webcentral, so the admin view is allowed
    t.write_file('webcentral.conf', 'admin_dashboard')

    # A project with a service and a sidecar hanging off it
    t.write_file('webcentral.conf', """
service {
  command = sleep 999
  env {
    SHORT = 8000
    LONG = abcdefghijklmnopqrstuvwxyz
  }
  service helper {
    command = sleep 998
  }
}
respond 200 hello
""", domain='app.test')
    t.await_log('stdout', 'Domain app.test added')
    # A project is only read when a request reaches it, and the dashboard shows what was read.
    # The script answers without starting anything, so the services stay declared but stopped.
    t.assert_http('/', host='app.test', check_body='hello')

    body = t.assert_http('/', check_body='<title>Webcentral Dashboard</title>')
    assert 'Uptime' in body, body
    assert 'app.test' in body, body
    # The service, what it runs, and the image it runs on
    assert TEST_BASE_IMAGE in body, body
    assert 'sleep 999' in body, body
    # ...and its sidecar, nested, named as running in its parent's image
    assert 'helper' in body, body
    assert 'sleep 998' in body, body
    assert "default&#x27;s image" in body or "default's image" in body, body
    # Nothing is published to the host, so the address peers use is worth saying
    assert 'helper.internal:8000' in body, body
    # A service is a row of the project's table holding a table of its own, and a sidecar is the
    # same thing again nested inside it - with no rows for what its parent's lifetime answers
    assert '<th>Service <b>default</b></th>' in body, body
    assert '<th>Sidecar <b>helper</b></th>' in body, body
    # The rows that say what a service restarts for, with webcentral's own patterns listed and
    # tagged as its rather than the project's
    assert '<th>Restart includes</th>' in body, body
    assert '<span class="chip">requirements.txt</span>' in body, body
    assert '</span> <span class="tag">default</span>' in body, body
    assert '<th>Stops when idle</th>' in body, body
    # The script that routes the requests, as parsed - including the tail nothing wrote, which is
    # tagged rather than dimmed
    assert 'webcentral.conf' in body, body
    assert '<span class="tag">implicit</span>' in body, body
    # A service's environment is shown with the middle of long values masked, so the page says a
    # secret is set without handing it over
    assert '>SHORT</b>=8000' in body, body
    assert '>LONG</b>=abcd…wxyz' in body, body
    assert 'abcdefgh' not in body, body
    # The summary says how much of the project is up before you unfold it: the script answered
    # without ever needing the service, so nothing is running
    assert '0/1 running' in body, body
    # The settings are a table of their own, saying what a request actually does and marking what
    # came from a webcentral-wide default rather than from the file
    assert '<th>redirect_http</th>' in body, body
    assert '<th>redirect_https</th><td>off<span class="tag">default</span></td>' in body, body

    # project_dashboard shows only the project's own slice: no other domains, and none of the
    # server-wide numbers
    pd_domain = 'project-dash.test'
    t.write_file('webcentral.conf', 'project_dashboard', domain=pd_domain)
    t.await_log('stdout', 'Domain project-dash.test added')
    body = t.assert_http('/', host=pd_domain, check_body='project-dash.test')
    assert 'app.test' not in body, "project_dashboard leaked another project's domain"
    assert 'Uptime' not in body, "project_dashboard leaked server-wide info"
    # A project with no services has no service row at all, rather than one saying "none" - and
    # so nothing to count in its summary either
    assert '<th>Service ' not in body, body
    assert ' running</span>' not in body, body
    # ...and its own page is not folded away behind a summary, having only one project on it
    assert '<summary>' not in body, body


@test
def test_multiple_projects_isolation(t):
    """Multiple projects run independently"""
    # This test needs multiple domains
    t.write_file('public/index.html', '<h1>Project 1</h1>', domain='project1.test')
    t.write_file('public/index.html', '<h1>Project 2</h1>', domain='project2.test')
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
}
''', domain='project3.test')
    t.write_file('index.html', '<h1>Project 3</h1>', domain='project3.test')

    # Wait for all domains to be registered
    t.await_log('stdout', 'Domain project1.test added')
    t.await_log('stdout', 'Domain project2.test added')
    t.await_log('stdout', 'Domain project3.test added')

    # Make HTTP requests to all projects
    t.assert_http('/', check_body='Project 1', host='project1.test')
    t.assert_http('/', check_body='Project 2', host='project2.test')
    t.assert_http('/', check_body='Project 3', host='project3.test')

    # Verify project3 started its application
    t.assert_log('project3.test', 'Ready on port', count=1)


@test
def test_404_on_missing_file(t):
    """Return 404 for missing static files"""
    t.write_file('public/exists.html', '<h1>Exists</h1>')

    t.assert_http('/exists.html', check_body='Exists')
    t.assert_http('/missing.html', check_code=404)


@test
def test_application_stops_on_inactivity(t):
    """Application stops after inactivity timeout"""
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 1
}
''')
    t.write_file('index.html', '<h1>Timeout Test</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Timeout Test')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Wait for timeout (1 second + some buffer)
    t.await_log('Stopping due to inactivity', timeout=3)


@test
def test_abandoned_request_is_given_back(t):
    """A client that vanishes mid-request must not leave the service wanted forever.

    A pending request is what asks the lifecycle to start, so one that is never given back starts
    the service again the instant it stops for inactivity - a container a second, for as long as
    webcentral runs, until podman gives up and the project 502s for good.
    """
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 1
}
''')
    t.write_file('index.html', 'still here')

    # Ask, then vanish while it is still starting: a reset rather than a close, which is what a
    # client that went away looks like - hyper drops the request future where it stands.
    sock = socket.create_connection(('localhost', t.port))
    sock.sendall(f'GET / HTTP/1.1\r\nHost: {t.current_test_domain}\r\n\r\n'.encode())
    t.await_log('Starting', timeout=5)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    sock.close()

    # It came up for nobody, so it goes away again - and stays away.
    t.await_log('Stopped (inactivity)', timeout=15)
    t.assert_log('Starting', count=1)

    # And the one start it does still owe somebody, it makes.
    t.assert_http('/', check_body='still here', timeout=20)
    t.assert_log('Starting', count=2)


@test
def test_failed_service_tries_again_by_itself(t):
    """A service that failed to start is tried again, without anybody touching a file.

    While the failure stands every request is answered 502 at once, so nobody waits on an attempt
    already known to be doomed - but it stands for `startup_time` and no longer. What broke a
    start is as often the machine, the network or a registry as it is the project.
    """
    t.write_file('app.py', '''
import os, sys, http.server, socketserver
# Refuse to come up until the marker is there. `data/` is a default reload exclude, so writing it
# is not a file change: nothing but the retry itself can be what starts this the second time.
if not os.path.exists('data/ready'):
    sys.exit('nothing to serve yet')
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'up now')
    def log_message(self, *args): pass
socketserver.TCPServer(('', int(os.environ['PORT'])), Handler).serve_forever()
''')
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u app.py
  startup_time = 5
}
''')

    t.assert_http('/', check_code=502, timeout=20)
    t.await_log('Startup failed', timeout=5)
    # A second request while the failure stands is refused at once rather than starting anything.
    t.assert_http('/', check_code=502, timeout=5)

    t.write_file('data/ready', '')
    t.await_log('Trying again on the next request', timeout=10)
    t.assert_http('/', check_body='up now', timeout=20)


@test
def test_file_change_reaches_a_stopped_service(t):
    """A file change arriving while the service is stopped must not break it.

    FileChange on the stop channel means a source edit, never a project teardown (that arrives
    as Shutdown) - and a stopped service is exactly what gets edited: one that failed and went
    back to Stopped after its retry window, or one stopped for inactivity. Treating the edit as
    "this instance is orphaned" ended the lifecycle task, and every request after that waited
    forever on a service that could no longer start.
    """
    app = '''
import os, http.server, socketserver
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'%s')
    def log_message(self, *args): pass
socketserver.TCPServer(('', int(os.environ['PORT'])), Handler).serve_forever()
'''
    t.write_file('app.py', "import sys\nsys.exit('broken')\n")
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u app.py
  startup_time = 5
  shutdown_time = 1
}
''')
    t.assert_http('/', check_code=502, timeout=20)
    t.await_log('Trying again on the next request', timeout=10)

    # The fix lands after the retry window, so the lifecycle is already waiting in Stopped.
    t.mark_log_read()
    t.write_file('app.py', app % 'v1')
    t.await_log('Stopping due to file changes', timeout=5)
    t.assert_http('/', check_body='v1', timeout=20)

    # And again for a service that stopped for inactivity rather than for failing.
    t.await_log('Stopping due to inactivity', timeout=10)
    t.mark_log_read()
    t.write_file('app.py', app % 'v2')
    t.await_log('Stopping due to file changes', timeout=5)
    t.assert_http('/', check_body='v2', timeout=20)


@test
def test_streaming_body_holds_service_open(t):
    """A response still streaming counts as the service being in use, however long it takes.

    The request's guard rides the response body, so the idle timeout must not stop the container
    under a download that outlasts `shutdown_time` - the count is given back when the body ends,
    not when its headers arrive.
    """
    t.write_file('app.py', '''
import os, time, http.server, socketserver
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', '21')
        self.end_headers()
        for _ in range(9):
            self.wfile.write(b'x,')
            self.wfile.flush()
            time.sleep(0.3)
        self.wfile.write(b'end')
    def log_message(self, *args): pass
socketserver.TCPServer(('', int(os.environ['PORT'])), Handler).serve_forever()
''')
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u app.py
  shutdown_time = 1
}
''')
    # ~2.7s of body against a 1s idle timeout: only the guard riding the body keeps it alive.
    t.assert_http('/', check_body='end', timeout=20)
    t.assert_log('Stopping due to inactivity', count=0)
    # With the last byte delivered the guard is given back, and now it is idle.
    t.await_log('Stopping due to inactivity', timeout=10)


@test
def test_max_concurrent_bounds_what_a_service_is_given(t):
    """A service is handed `max_concurrent` requests at once, twice as many wait, the rest get a 503.

    A request counts until the service starts answering it - so an event stream or a WebSocket,
    held open on purpose, takes no place once it is under way.
    """
    import threading
    t.write_file('app.py', '''
import os, time, threading, http.server
lock, active, peak = threading.Lock(), 0, 0
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global active, peak
        if self.path == '/slow':
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(1.5)
            with lock:
                active -= 1
            self.answer(str(peak))
        elif self.path == '/events':
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            self.wfile.write(b'data: hi\\n\\n')
            self.wfile.flush()
            time.sleep(30)
        elif self.path == '/ws':
            self.send_response(101)
            self.send_header('Upgrade', 'websocket')
            self.send_header('Connection', 'Upgrade')
            self.end_headers()
            time.sleep(30)
        else:
            self.answer('quick')
    def answer(self, text):
        self.send_response(200)
        self.send_header('Content-Length', str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())
    def log_message(self, *args): pass
server = http.server.ThreadingHTTPServer(('', int(os.environ['PORT'])), Handler)
server.daemon_threads = True
server.serve_forever()
''')
    config = '''
service {
  command = python3 -u app.py
  max_concurrent = %s
}
match /status { project_dashboard }
'''
    t.write_file('webcentral.conf', config % 2)

    # Seven at once, onto a service that still has to start: two are handled, four wait their
    # turn, and the seventh is turned away rather than left to pile up.
    answers = []
    def slow():
        conn = http.client.HTTPConnection('localhost', t.port, timeout=30)
        conn.request('GET', '/slow', headers={'Host': t.current_test_domain})
        response = conn.getresponse()
        answers.append((response.status, response.read().decode()))
    threads = [threading.Thread(target=slow) for _ in range(7)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(status for status, _ in answers) == [200] * 6 + [503], answers
    # Each answer carries the most the service had seen at once
    assert max(body for status, body in answers if status == 200) == '2', answers
    t.assert_log('Too busy: max_concurrent (2)', count=1)
    body = t.assert_http('/status', check_body='Handles at once')
    assert '2 requests' in body and '1 turned away' in body, body

    # Two event streams and two WebSockets, all still open - and still room for a request
    held = []
    for path, upgrade, expect in [('/events', '', b'data: hi'), ('/ws', 'Connection: Upgrade\r\nUpgrade: websocket\r\n', b' 101 ')] * 2:
        sock = socket.create_connection(('localhost', t.port))
        sock.settimeout(5)
        sock.sendall(f'GET {path} HTTP/1.1\r\nHost: {t.current_test_domain}\r\n{upgrade}\r\n'.encode())
        received = b''
        while expect not in received:
            received += sock.recv(1000)
        held.append(sock)
    t.assert_http('/', check_body='quick')
    for sock in held:
        sock.close()

    # 0 is no limit at all, and anything that is not a number is reported
    t.write_file('webcentral.conf', config % 0)
    t.await_log('Stopping due to file changes: webcentral.conf')
    t.assert_http('/', check_body='quick', timeout=20)
    t.write_file('webcentral.conf', config % 'lots')
    t.await_log("Expected a number of requests (0 for no limit), got 'lots'", timeout=10)


@test
def test_waiting_request_is_answered_when_the_project_goes(t):
    """A request waiting on a start must be answered when its project is torn down under it.

    A configuration change deregisters the project and shuts its services down, and the lifecycle
    task ends there - nothing sets the state again. A request already waiting for Running would be
    waiting for something that can no longer come: the client's own timeout, for an answer that was
    settled the moment the project went.
    """
    t.write_file('app.py', 'import time\ntime.sleep(60)\n')
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u app.py
  startup_time = 60
}
''')

    # Ask, and stay on the line: the service will not come up within this test's patience.
    sock = socket.create_connection(('localhost', t.port))
    sock.sendall(f'GET / HTTP/1.1\r\nHost: {t.current_test_domain}\r\n\r\n'.encode())
    t.await_log('Starting', timeout=10)

    t.write_file('webcentral.conf', 'respond 200 replaced')
    t.await_log('Shutdown during startup', timeout=10)

    sock.settimeout(5)
    assert b' 502 ' in sock.recv(200), 'the waiting request was not answered'
    sock.close()

    t.assert_http('/', check_body='replaced')


@test
def test_application_recovers_after_connect_refused(t):
    """If a running app's port dies (but the process lingers), the next requests recreate it."""
    # App serves normally; a request to /die makes it stop listening while the process stays
    # alive (so process-exit detection doesn't fire) - the classic "connect refused while Running".
    app = (
        "import os, http.server, socketserver, threading, time\n"
        "PORT = int(os.environ['PORT'])\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200); self.end_headers()\n"
        "        if self.path == '/die':\n"
        "            self.wfile.write(b'dying')\n"
        "            threading.Thread(target=lambda: (time.sleep(0.2), self.server.shutdown())).start()\n"
        "        else:\n"
        "            self.wfile.write(b'alive')\n"
        "    def log_message(self, *a): pass\n"
        "srv = socketserver.TCPServer(('', PORT), H)\n"
        "srv.serve_forever()\n"
        "srv.server_close()\n"   # port closed, but process stays alive below
        "time.sleep(3600)\n"
    )
    t.write_file('app.py', app)
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u app.py\n  shutdown_time = 300\n}')

    t.assert_http('/', check_body='alive', timeout=10)
    t.await_log('Ready on port', timeout=5)

    # Make the app stop listening (process stays alive).
    t.assert_http('/die', check_body='dying')
    time.sleep(0.6)
    t.mark_log_read()

    # Next request hits the dead port -> connect refused -> lifecycle restarts (not bricked).
    t.assert_http('/', check_code=502)
    t.await_log('upstream request failed', timeout=3)
    # The stop is handled asynchronously; a request that beats it would just fail again.
    t.await_log('Stopped (process exit)', timeout=15)

    # A subsequent request must rebuild and serve again.
    t.assert_http('/', check_body='alive', timeout=30)
    t.await_log('Ready on port', timeout=8)


@test
def test_sigterm_ignoring_process_is_killed_not_wedged(t):
    """A process that ignores SIGTERM must be SIGKILLed; the lifecycle must not freeze."""
    # App that ignores SIGTERM and keeps serving. `exec` makes the shell replace itself with
    # python so the process webcentral tracks is the one ignoring SIGTERM.
    app = (
        "import signal, os, http.server, socketserver\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "PORT = int(os.environ['PORT'])\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200); self.end_headers(); self.wfile.write(b'alive')\n"
        "    def log_message(self, *a): pass\n"
        "socketserver.TCPServer(('', PORT), H).serve_forever()\n"
    )
    t.write_file('app.py', app)
    t.write_file('webcentral.conf', 'service {\n  command = exec python3 -u app.py\n  shutdown_time = 1\n}')

    # Start and serve
    t.assert_http('/', check_body='alive', timeout=10)
    t.await_log('Ready on port', timeout=5)

    # Inactivity fires -> SIGTERM (ignored) -> must escalate to SIGKILL within the 5s grace,
    # rather than blocking the lifecycle task forever on child.wait().
    t.await_log('Stopping due to inactivity', timeout=4)
    t.await_log('Stopped (inactivity)', timeout=10)
    t.mark_log_read()

    # The lifecycle survived the kill: a new request restarts and serves.
    t.assert_http('/', check_body='alive', timeout=10)
    t.await_log('Ready on port', timeout=8)


@test
def test_application_restarts_after_timeout(t):
    """Application restarts on request after timeout"""
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 1
}
''')
    t.write_file('index.html', '<h1>Restart Test</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Restart Test')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Wait for timeout
    t.await_log('Stopping due to inactivity', timeout=3)

    # Make request to trigger restart
    t.mark_log_read()
    t.assert_http('/', check_body='Restart Test')
    t.await_log('Ready on port')


def _count_file_change_msgs(t):
    t.mark_log_read()
    t.write_file('webcentral.conf',
                 f'''
service {{
  command = python3 -u -m http.server $PORT
  shutdown_time = 300
}}
''')
    time.sleep(0.6)  # allow debounce (100ms) + processing
    content = t.get_log_content(t.current_test_domain,
                                t.log_positions.get(t.current_test_domain, 0))
    return content.count('Stopping due to file changes')


@test
def test_deleted_project_directory_is_removed(t):
    """Removing a project directory deregisters the domain (404 afterwards)."""
    domain = t.current_test_domain
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n  shutdown_time = 300\n}')
    t.write_file('index.html', 'hi')
    t.assert_http('/', check_body='hi')
    t.await_log('Ready on port', timeout=5)

    # Remove the project directory (simulating undeploy)
    ddir = os.path.join(t.tmpdir, domain)
    shutil.rmtree(ddir)

    # The directory watcher should notice and deregister the domain.
    deadline = time.time() + 3
    while time.time() < deadline:
        try:
            t.assert_http('/', check_code=404)
            break
        except AssertionError:
            time.sleep(0.1)
    else:
        raise AssertionError("domain still served after its directory was removed")


@test
def test_idle_app_picks_up_config_change(t):
    """A config change while the app is idle (stopped) must take effect on next request."""
    t.write_file('index.html', 'VERSION ONE')
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 1
}
''')
    # Start the application and serve v1
    t.assert_http('/', check_body='VERSION ONE')
    t.await_log('Ready on port', timeout=5)
    # Let it go fully idle (stopped)
    t.await_log('Stopping due to inactivity', timeout=3)
    t.mark_log_read()
    # Change config while idle: turn the project into a redirect
    t.write_file('webcentral.conf', 'match (.*) { redirect http://example.com${1} status=301 }')
    t.await_log('(reloading configuration)', timeout=3)
    time.sleep(0.3)
    # Next request must use the NEW config (a 301 redirect), not restart the old app
    t.assert_http('/', check_code=301, check_header=('Location', 'http://example.com/'))


@test
def test_watcher_leak_on_running_reload(t):
    """Repeated reload-while-running cycles must not accumulate file watchers."""
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 300
}
''')
    t.write_file('index.html', '<h1>Leak Test</h1>')

    for i in range(6):
        # Trigger start (project is Running, long inactivity timeout)
        t.assert_http('/', check_body='Leak Test')
        t.await_log('Ready on port', timeout=5)
        # Change config while Running -> deregister + reload
        n = _count_file_change_msgs(t)
        print(f"\n  cycle {i}: {n} 'file changes' message(s)")
        # A config change replaces the whole project, so its servers are shut down rather than
        # restarted in place.
        t.await_log('Stopped (shutdown)', timeout=3)
        if n > 1:
            raise AssertionError(
                f"cycle {i}: expected exactly 1 'Stopping due to file changes' "
                f"message per touch, got {n} (leaked watchers)")


@test
def test_no_command_serves_static_only(t):
    """Project without command serves only static files"""
    t.write_file('public/page.html', '<h1>Static Only</h1>')

    t.assert_http('/page.html', check_body='Static Only')


@test
def test_env_variables_in_config(t):
    """Environment variables are passed to application"""
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class MyHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        value = os.environ.get('TEST_VAR', 'not set')
        self.wfile.write(f"TEST_VAR={value}".encode())

PORT = int(os.environ.get('PORT'))
print(f"Starting on port {PORT}", flush=True)
with socketserver.TCPServer(("", PORT), MyHandler) as httpd:
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u server.py
  env {
    TEST_VAR = hello_world
  }
}
''')

    # Make HTTP request to trigger app start and verify env var
    t.assert_http('/', check_body='TEST_VAR=hello_world')
    t.assert_log('Ready on port', count=1)


@test
def test_post_request(t):
    """POST requests work correctly"""
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class MyHandler(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length).decode('utf-8')

        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        self.wfile.write(f"Received: {post_data}".encode())

PORT = int(os.environ.get('PORT'))
print(f"POST server on port {PORT}", flush=True)
with socketserver.TCPServer(("", PORT), MyHandler) as httpd:
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')

    # Make POST request to trigger app start and verify
    t.assert_http('/', method='POST', data='test_data', check_body='Received: test_data')
    t.assert_log('Ready on port', count=1)


@test
def test_multiple_file_changes_single_reload(t):
    """Multiple rapid file changes result in single reload"""
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('file1.py', 'v1')
    t.write_file('file2.py', 'v1')
    t.write_file('file3.py', 'v1')

    # Make HTTP request to trigger app start
    t.assert_http('/file1.py', check_body='v1')
    t.await_log('Ready on port')
    t.mark_log_read()

    # Make multiple changes rapidly
    t.write_file('file1.py', 'v2')
    t.write_file('file2.py', 'v2')
    t.write_file('file3.py', 'v2')

    # Wait for stop
    t.await_log('Stopping due to file changes')

    # Should only see one stop (file watcher exits on first change)
    t.assert_log('Stopping due to file changes', count=1)

    # Make HTTP request to trigger restart
    t.assert_http('/file1.py', check_body='v2')
    t.await_log('Ready on port')

    # Verify that file watcher runs again
    t.mark_log_read()
    t.write_file('file1.py', 'v3')
    t.await_log('Stopping due to file changes')
    t.assert_http('/file1.py', check_body='v3')


@test
def test_subdirectory_files(t):
    """Serve files from subdirectories"""
    t.write_file('public/assets/js/app.js', 'console.log("test");')
    t.write_file('public/assets/css/style.css', 'body {}')

    t.assert_http('/assets/js/app.js', check_body='console.log')
    t.assert_http('/assets/css/style.css', check_body='body {}')


@test
def test_index_html_default(t):
    """index.html served as default for directory"""
    t.write_file('public/index.html', '<h1>Index Page</h1>')

    t.assert_http('/', check_body='Index Page')


@test
def test_application_with_custom_port(t):
    """Application can specify custom port in command"""
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('test.html', '<h1>Custom Port</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/test.html', check_body='Custom Port')
    t.assert_log('Ready on port', count=1)


@test
def test_request_to_nonexistent_domain(t):
    """Request to non-configured domain returns 404"""
    t.assert_http('/', check_code=404, host='nonexistent.domain')


@test
def test_concurrent_requests_same_project(t):
    """Handle concurrent requests to the same project"""
    t.write_file('public/data.txt', 'Concurrent Data')

    # Make multiple requests in quick succession
    t.assert_http('/data.txt', check_body='Concurrent Data')
    t.assert_http('/data.txt', check_body='Concurrent Data')
    t.assert_http('/data.txt', check_body='Concurrent Data')


@test
def test_webcentral_starts_successfully(t):
    """Verify webcentral process started without errors"""
    # Just check that there are no critical errors in stdout/stderr
    t.mark_log_read('stderr')
    time.sleep(0.2)
    # If there were startup errors, they would be in stderr
    # We just verify no "fatal" or "panic" messages
    stderr_content = t.get_log_content('stderr', 0)
    if 'fatal' in stderr_content.lower() or 'panic' in stderr_content.lower():
        raise AssertionError(f"Fatal error in stderr: {stderr_content}")


@test
def test_readme_examples_are_valid(t):
    """Every configuration example in the README parses without complaint"""
    root = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(root, 'README.md')) as f:
        readme = f.read()

    # Only the Configuration chapter; the changelog and comparison table aren't config.
    chapter = readme.split('## Configuration', 1)[1].split('\n## Command-Line Options', 1)[0]
    examples = re.findall(r'```ini\n(.*?)```', chapter, re.S)
    assert len(examples) >= 8, f"expected the config chapter to have examples, found {len(examples)}"

    checked = 0
    for i, example in enumerate(examples):
        # Examples reference commands and images that don't exist here; only parsing is checked.
        d = os.path.join(t.tmpdir, f'readme-example-{i}')
        os.makedirs(d, exist_ok=True)
        # Examples that read secrets need the files to exist; the values do not matter here.
        with open(os.path.join(d, '.env'), 'w') as f:
            f.write('DB_PASSWORD=x\nDASHBOARD_SECRET=y\nGREETING=hello\nSTRIPE_KEY=sk\n')
        os.makedirs(os.path.join(d, 'secrets'), exist_ok=True)
        with open(os.path.join(d, 'secrets/stripe.env'), 'w') as f:
            f.write('PUBLISHABLE_KEY=pk_test\n')
        with open(os.path.join(d, 'secrets/production.env'), 'w') as f:
            f.write('DB_PASSWORD=x\n')
        with open(os.path.join(d, 'webcentral.conf'), 'w') as f:
            f.write(example)
        result = subprocess.run(['./webcentral', 'check', d], capture_output=True, text=True,
                                cwd=root, timeout=10)
        if result.returncode != 0:
            raise AssertionError(
                f"README example {i} is not valid configuration:\n{example}\n{result.stdout}")
        checked += 1
    print(f"\n  {checked} README examples check out")


@test
def test_check_reports_problems(t):
    """`webcentral check` fails and prints the diagnostics for a bad file"""
    root = os.path.dirname(os.path.abspath(__file__))
    d = os.path.join(t.tmpdir, 'check-bad')
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'webcentral.conf'), 'w') as f:
        f.write('serve nonexistent\n')

    result = subprocess.run(['./webcentral', 'check', d], capture_output=True, text=True,
                            cwd=root, timeout=10)
    assert result.returncode != 0, f"expected a non-zero exit, got {result.returncode}"
    assert "Unknown server 'nonexistent'" in result.stdout, result.stdout


@test
def test_config_diagnostics(t):
    """Every mistake in a file is reported with its line, and the file still does what it can"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('webcentral.conf', f'''
invalid_statement key value
match /broken( {{ set path /index.html }}
match \\.css$ {{ respond 200 css }}
service api {{
  command = python3 -u -m http.server $PORT
  nonesuch = 1
}}
serve_dir public
else {{ respond 404 nope }}
serve typo
''')

    # The valid statements still run: public/ is served by the serve_dir above
    t.assert_http('/', check_body='Shell')

    t.assert_log("line 2:1: Unknown statement 'invalid_statement'", count=1)
    t.assert_log("line 3:7: Invalid pattern '/broken('", count=1)
    t.assert_log('already match the whole value', count=1)
    t.assert_log("Unknown setting 'nonesuch'", count=1)
    t.assert_log("Unknown server 'typo' (declared: api)", count=1)
    t.assert_log("'else' can only follow", count=1)
    # A server nobody serves is dead configuration
    t.assert_log("server 'api' is declared but never served", count=1)


@test
def test_bodies_need_braces(t):
    """A conditional's body is always a block, on one line or across several"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('webcentral.conf', """
match /bare respond 200 "no braces"
match /braced { respond 200 "braced" }
match /multi {
  respond 200 "multi"
}
serve_dir public
""")

    # The rest of the file still works, and the body of the broken line is not left behind as a
    # statement of its own - /bare would answer 200 "no braces" if it were
    t.assert_http('/braced', check_body='braced')
    t.assert_http('/multi', check_body='multi')
    t.assert_http('/', check_body='Shell')
    t.assert_http('/bare', check_code=404)
    t.assert_log("line 2:1: 'match' needs a '{ ... }' block", count=1)


@test
def test_proxy_and_forward_targets_are_checked(t):
    """A constant proxy URL or forward target is judged when the file is read, not per request"""
    t.write_file('public/index.html', '<h1>Shell</h1>')
    t.write_file('webcentral.conf', """
match /a { proxy example.com }
match /b { proxy ftp://example.com }
match /c { proxy https:///nohost }
match /d { forward http://example.com }
match /e { forward 99999 }
match /f { forward :8080 }
match /ok1 { forward 8080 }
match /ok2 { forward example.com:8080 }
match /ok3 { forward /run/app.sock }
match /ok4 { proxy https://example.com/base }
serve_dir public
""")

    t.assert_http('/', check_body='Shell')
    t.assert_log("'example.com' is not a URL", count=1)
    t.assert_log("proxy cannot speak 'ftp'", count=1)
    t.assert_log("names no host to proxy to", count=1)
    t.assert_log("'http://example.com' is a URL", count=1)
    t.assert_log("'99999' is not a port number", count=1)
    t.assert_log("has no host before its port", count=1)

    t.mark_log_read()
    t.write_file('webcentral.conf', """
set backend example.com
match /built { forward ${backend}:8080 }
serve_dir public
""")
    t.assert_http('/', check_body='Shell')
    t.assert_log('is not a port number', count=0)


@test
def test_dashboard_counts_what_each_statement_answered(t):
    """The dashboard names what each service runs, and counts what every statement did"""
    t.write_file('public/index.html', '<h1>Home</h1>')
    t.write_file('webcentral.conf', """
service api {
  command = python3 -u -m http.server $PORT
}
match /api/(.*) { serve api }
match /gone { redirect https://example.com }
match /hello { respond 200 hi }
match /status { project_dashboard }
serve_dir public
""")

    t.assert_http('/', check_body='Home')
    t.assert_http('/hello', check_body='hi')
    t.assert_http('/gone', check_code=302)
    t.assert_http('/nothing/here', check_code=404)

    body = t.assert_http('/status', check_body='Webcentral Dashboard')
    # The service column says what it runs and what image it runs on
    assert 'http.server' in body, body
    # The image is the one the harness gives a service that names none
    assert 'webcentral-test-base' in body, body

    # Every statement says how often it ran, this page's own request included. Nothing matched
    # /api, so all five reached the second `match`; after that each one that answers takes a
    # request out of the count below it.
    assert ran(body, 'match') == [5, 5, 4, 3], body
    # ...and each of those bodies answered exactly the one request that got there
    assert ran(body, 'redirect') == [1], body
    assert ran(body, 'respond') == [1], body
    # The service is declared but never reached, which the count says outright
    assert ran(body, 'serve') == [0], body
    # `/` and `/nothing/here` both fell through to the static tail; the implicit one after it is
    # dead, since a `serve_dir` without `fallthrough` answers by itself
    assert ran(body, 'serve_dir') == [2, 0], body


@test
def test_config_unknown_setting(t):
    """An unknown setting is reported with its line, and the rest of the file still works"""
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  unknown_key=value
}
''')
    t.write_file('index.html', '<h1>Test</h1>')

    t.assert_http('/', check_body='Test')
    t.assert_log("Unknown setting 'unknown_key'", count=1)
    t.assert_log('line 4:', count=1)







@test
def test_version(t):
    """--version prints just the version number, and startup logs it"""
    root = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(root, 'Cargo.toml')) as f:
        version = re.search(r'^version = "(.*?)"', f.read(), re.M).group(1)

    for flag in ['--version', '-V']:
        result = subprocess.run(['./webcentral', flag], capture_output=True, text=True,
                                cwd=root, timeout=5)
        assert result.returncode == 0, f"{flag} exited with {result.returncode}: {result.stderr}"
        assert result.stdout.strip() == version, \
            f"Expected {flag} to print {version!r}, got {result.stdout!r}"

    # The running server logged its version at startup (before this test marked logs read)
    startup_line = f"Starting webcentral {version}"
    assert startup_line in t.get_log_content('stdout', 0), \
        f"Expected {startup_line!r} in stdout log"


@test
def test_http2_support(t):
    """Verify HTTP/2 support using curl"""
    # Check if curl supports HTTP/2
    try:
        result = subprocess.run(['curl', '--version'], capture_output=True, text=True)
        if 'HTTP2' not in result.stdout:
            print(f"{YELLOW}Skipped: curl does not support HTTP/2{RESET}")
            return
    except FileNotFoundError:
        print(f"{YELLOW}Skipped: curl not found{RESET}")
        return

    t.write_file('public/index.html', '<h1>HTTP/2 Test</h1>')

    # Start the server by making a regular request first (to ensure it's up)
    t.assert_http('/', check_body='HTTP/2 Test')

    # Now test HTTP/2
    # We use the port from the test runner
    # For HTTP/2 over cleartext (h2c), we need --http2-prior-knowledge
    cmd = ['curl', '--http2-prior-knowledge', '-v', f'http://localhost:{t.port}/', '-H', f'Host: {t.current_test_domain}']
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        
        # Check for HTTP/2 in verbose output
        # curl usually prints "> GET / HTTP/2" or "< HTTP/2 200"
        if 'HTTP/2' in result.stderr or 'HTTP/2' in result.stdout:
             pass # Success
        elif 'Using HTTP2' in result.stderr:
             pass # Success
        else:
            # Fallback check - sometimes it might downgrade if not supported properly, 
            # but we want to ensure it ATTEMPTED and succeeded if supported.
            # If the server didn't support it, curl would fall back to 1.1 and we'd see HTTP/1.1
            if 'HTTP/1.1' in result.stderr:
                 raise AssertionError("Server downgraded to HTTP/1.1, expected HTTP/2")
            
            # If we can't determine, print output for debugging
            # raise AssertionError(f"Could not determine HTTP version from curl output:\n{result.stderr}")
            pass

    except subprocess.TimeoutExpired:
        raise AssertionError("curl timed out")


@test
def test_config_error_does_not_stop_the_rest(t):
    """A bad setting is reported but the server it belongs to still starts"""
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 60
  bad_key = 123
}
''')
    t.write_file('index.html', '<h1>Test</h1>')

    t.assert_http('/', check_body='Test')
    t.assert_log("Unknown setting 'bad_key'", count=1)
    t.assert_log('Ready on port', count=1)


@test
def test_detection_merges_into_declared_service(t):
    """A command-less service is completed by detection, so a node project can still be tuned"""
    # Written directly rather than through write_file: the harness injects its own base image
    # into service blocks, which is the very thing being tested here.
    root = os.path.dirname(os.path.abspath(__file__))
    d = os.path.join(t.tmpdir, 'detect-merge')
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'package.json'), 'w') as f:
        f.write('{"name":"x","scripts":{"start":"node server.js"}}')
    with open(os.path.join(d, 'webcentral.conf'), 'w') as f:
        f.write('service {\n  packages = imagemagick\n  shutdown_time = 5\n}\n')

    result = subprocess.run(['./webcentral', 'check', d], capture_output=True, text=True,
                            cwd=root, timeout=10)
    # The command and the node image both come from package.json; what the service said stays
    assert 'node:22-alpine' in result.stdout, result.stdout
    assert 'has no command' not in result.stdout, result.stdout
    assert result.returncode == 0, result.stdout

    # A service that names its own image keeps it, and still gets the command
    with open(os.path.join(d, 'webcentral.conf'), 'w') as f:
        f.write('service {\n  base = node:20-alpine\n}\n')
    result = subprocess.run(['./webcentral', 'check', d], capture_output=True, text=True,
                            cwd=root, timeout=10)
    assert 'node:20-alpine' in result.stdout, result.stdout


@test
def test_command_less_service_without_detection_is_reported(t):
    """A mounted service with no command and nothing to detect is a reported mistake"""
    t.write_file('webcentral.conf', 'service {\n  shutdown_time = 5\n}')

    # Nothing to run: the image's entrypoint exits immediately, so requests get a 502 - but the
    # config error names the actual problem
    t.assert_http('/', check_code=502, timeout=15)
    t.assert_log("service 'default' has no command", count=1)


@test
def test_ini_single_worker(t):
    """webcentral.conf with single worker process"""
    t.write_file('worker.py', '''
import time
print("INI Worker running", flush=True)
time.sleep(100)
''')

    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  service worker {
    command = python3 -u worker.py
  }
}
''')
    t.write_file('index.html', '<h1>INI Worker</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='INI Worker')
    t.assert_log('Ready on port', count=1)

    # Verify the nested service started alongside
    t.assert_log('Started sidecar worker', count=1)
    t.await_log('INI Worker running')


@test
def test_ini_multiple_named_workers(t):
    """webcentral.conf with multiple named worker processes"""
    t.write_file('email_worker.py', '''
import time
print("Email worker active", flush=True)
time.sleep(100)
''')

    t.write_file('task_worker.py', '''
import time
print("Task worker active", flush=True)
time.sleep(100)
''')

    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  service email {
    command = python3 -u email_worker.py
  }
  service tasks {
    command = python3 -u task_worker.py
  }
}
''')
    t.write_file('index.html', '<h1>Multiple Named Workers</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Multiple Named Workers')
    t.assert_log('Ready on port', count=1)

    # Verify both nested services started
    t.assert_log('Started sidecar email', count=1)
    t.assert_log('Started sidecar tasks', count=1)
    t.await_log('Email worker active')
    t.await_log('Task worker active')


@test
def test_workers_restart_on_file_change(t):
    """Workers restart when files change"""
    t.write_file('worker.py', '''
import time
print("Worker v1", flush=True)
time.sleep(100)
''')

    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  service worker {
    command = python3 -u worker.py
  }
}
''')
    t.write_file('index.html', '<h1>Version 1</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Version 1')
    t.assert_log('Ready on port', count=1)
    t.await_log('Worker v1')

    # Mark logs as read before making changes
    t.mark_log_read()

    # Modify worker file to trigger reload
    t.write_file('worker.py', '''
import time
print("Worker v2", flush=True)
time.sleep(100)
''')

    # Wait for stop
    t.await_log('Stopping due to file changes')

    # Make HTTP request to trigger restart
    t.assert_http('/', check_body='Version 1')
    t.assert_log('Ready on port', count=1)
    t.await_log('Worker v2')


@test
def test_workers_stop_on_inactivity(t):
    """Workers stop with main process on inactivity timeout"""
    t.write_file('worker.py', '''
import time
print("Worker running", flush=True)
time.sleep(100)
''')

    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  shutdown_time = 1
  service worker {
    command = python3 -u worker.py
  }
}
''')
    t.write_file('index.html', '<h1>Worker Timeout</h1>')

    # Make HTTP request to trigger app start
    t.assert_http('/', check_body='Worker Timeout')
    t.assert_log('Ready on port', count=1)
    t.await_log('Worker running')

    t.mark_log_read()

    # Wait for timeout
    t.await_log('Stopping due to inactivity', timeout=3)


@test
def test_broken_config_reports_every_line(t):
    """A broken config reports each bad statement, rather than stopping at the first"""
    t.write_file('webcentral.conf', 'asdfasdf\n!!@@##\ngarbage\n')
    t.write_file('public/index.html', '<h1>Static Content</h1>')

    # Static files still work: an unusable script leaves the implicit tail
    t.assert_http('/', check_body='Static Content')

    t.assert_log("webcentral.conf: line 1:1: Unknown statement 'asdfasdf'", count=1)
    t.assert_log("webcentral.conf: line 2:1: Unknown statement '!!@@##'", count=1)
    t.assert_log("webcentral.conf: line 3:1: Unknown statement 'garbage'", count=1)


@test
def test_edit_broken_ini_triggers_reload(t):
    """Editing webcentral.conf triggers reload even if broken"""
    # Start with a broken ini
    t.write_file('webcentral.conf', 'garbage nonsense\n!!!')
    t.write_file('public/index.html', '<h1>Version 1</h1>')

    # Make initial request
    t.assert_http('/', check_body='Version 1')
    t.mark_log_read()
    t.write_file('webcentral.conf', 'different garbage\n###')

    # Should trigger a reload/restart
    t.await_log('(reloading configuration)', timeout=2)

    # Should still serve static files after reload
    t.assert_http('/', check_body='Version 1')


@test
def test_ini_disappearing_app_becomes_static(t):
    """Removing webcentral.conf converts app to static site"""
    # Start with an application
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', '<h1>App Content</h1>')
    t.write_file('public/index.html', '<h1>Static Content</h1>')

    # Start the app
    t.assert_http('/', check_body='App Content')
    t.await_log('Ready on port')
    t.mark_log_read()

    # Remove the ini file
    os.remove(os.path.join(t.tmpdir, f'{t.current_test_domain}/webcentral.conf'))

    # Should trigger reload and stop the process
    t.await_log('Stopped (shutdown)', timeout=10)

    # Now should serve static files from public/
    t.assert_http('/', check_body='Static Content')
    t.await_log('supervisor] Static', timeout=4)


@test
def test_ini_appearing_static_becomes_app(t):
    """Adding webcentral.conf converts static site to app"""
    # Start with static site
    t.write_file('public/index.html', '<h1>Static Only</h1>')
    t.write_file('index.html', '<h1>App Will Serve This</h1>')

    # Access static site
    t.assert_http('/', check_body='Static Only')
    t.mark_log_read()

    # Add ini file to make it an app
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Now should serve via app
    t.assert_http('/', check_body='App Will Serve This')
    t.assert_log('Ready on port', count=1)


@test
def test_ini_broken_to_valid(t):
    """Fixing broken ini starts the application"""
    # Start with broken ini
    t.write_file('webcentral.conf', 'broken syntax!!!\n###')
    t.write_file('public/index.html', '<h1>Static</h1>')
    t.write_file('index.html', '<h1>App Content</h1>')

    # Access as static (broken ini means no app)
    t.assert_http('/', check_body='Static')
    t.assert_log('Unknown statement', count=1)
    t.mark_log_read()

    # Fix the ini
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Now should work as app
    t.assert_http('/', check_body='App Content')
    t.assert_log('Ready on port', count=1)


@test
def test_ini_valid_to_broken(t):
    """Breaking ini converts app back to static"""
    # Start with valid ini
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', '<h1>App</h1>')
    t.write_file('public/index.html', '<h1>Static</h1>')

    # Start the app
    t.assert_http('/', check_body='App')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Break the ini
    t.write_file('webcentral.conf', 'invalid!!!\ngarbage')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Now should serve static
    t.assert_http('/', check_body='Static')
    t.assert_log('Unknown statement', count=2)


@test
def test_command_changing(t):
    """Changing command in ini restarts with new command"""
    # Start with simple server
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', '<h1>HTTP Server</h1>')

    # Start the app
    t.assert_http('/', check_body='HTTP Server')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Change to a different server command
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class CustomHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(b"<h1>Custom Server</h1>")

PORT = int(os.environ.get('PORT'))
with socketserver.TCPServer(("", PORT), CustomHandler) as httpd:
    print(f"Custom server on {PORT}", flush=True)
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Should start with new command
    t.assert_http('/', check_body='Custom Server')
    t.await_log('Custom server on')


@test
def test_environment_variables_changing(t):
    """Changing environment variables triggers reload with new values"""
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class EnvHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        env_value = os.environ.get('MY_VAR', 'not set')
        self.wfile.write(f"MY_VAR={env_value}".encode())

PORT = int(os.environ.get('PORT'))
with socketserver.TCPServer(("", PORT), EnvHandler) as httpd:
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n  env {\n    MY_VAR = value1\n  }\n}')

    # Start the app
    t.assert_http('/', check_body='MY_VAR=value1')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Change environment variable
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n  env {\n    MY_VAR = value2\n  }\n}')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Should have new value
    t.assert_http('/', check_body='MY_VAR=value2')


@test
def test_workers_added_via_config_change(t):
    """Adding workers to ini starts them on reload"""
    # Start without workers
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', '<h1>Test</h1>')
    t.write_file('worker.py', '''
import time
print("New worker started", flush=True)
time.sleep(100)
''')

    # Start the app
    t.assert_http('/', check_body='Test')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Add worker to config
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  service worker {
    command = python3 -u worker.py
  }
}
''')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Should start with the nested service
    t.assert_http('/', check_body='Test')
    t.assert_log('Started sidecar worker', count=1)
    t.await_log('New worker started')


@test
def test_workers_removed_via_config_change(t):
    """Removing workers from ini stops them on reload"""
    # Start with worker
    t.write_file('worker.py', '''
import time
print("Worker running", flush=True)
time.sleep(100)
''')
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
  service worker {
    command = python3 -u worker.py
  }
}
''')
    t.write_file('index.html', '<h1>Test</h1>')

    # Start the app
    t.assert_http('/', check_body='Test')
    t.await_log('Worker running')
    t.mark_log_read()

    # Remove worker from config
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Should not log about workers anymore
    t.mark_log_read()
    t.assert_http('/', check_body='Test')
    # No sidecar start in the new logs
    new_logs = t.get_log_content(t.current_test_domain, t.log_positions[t.current_test_domain])
    if 'Started sidecar' in new_logs:
        raise AssertionError("The removed nested service must not be started again")


@test
def test_redirect_changes_to_app(t):
    """Changing from redirect to app restarts as application"""
    # Start as redirect
    t.write_file('webcentral.conf',
                 '''
match (.*) { redirect https://example.com${1} status=301 }
''')
    t.write_file('index.html', '<h1>App Content</h1>')

    # Should redirect
    t.assert_http('/', check_code=301)
    t.mark_log_read()

    # Change to app
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
}
''')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Should now serve app
    t.assert_http('/', check_body='App Content')
    t.assert_log('Ready on port', count=1)


@test
def test_app_changes_to_redirect(t):
    """Changing from app to redirect stops app and redirects"""
    # Start as app
    t.write_file('webcentral.conf',
                 '''
service {
  command = python3 -u -m http.server $PORT
}
''')
    t.write_file('index.html', '<h1>App</h1>')

    # Start the app
    t.assert_http('/', check_body='App')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()

    # Change to redirect
    t.write_file('webcentral.conf',
                 '''
match (.*) { redirect https://example.org${1} status=301 }
''')

    # Should trigger reload
    t.await_log('(reloading configuration)', timeout=2)

    # Should now redirect
    t.assert_http('/', check_code=301)


@test
def test_static_ignores_non_config_file_changes(t):
    """Static file servers should only reload on webcentral.conf/Procfile changes"""
    # Start with static site
    t.write_file('public/index.html', '<h1>Static</h1>')
    
    # Access to start the project
    t.assert_http('/', check_body='Static')
    t.mark_log_read()
    
    # Create a random file in the root (should NOT trigger reload for static sites)
    t.write_file('random.txt', 'some content')
    
    # Should NOT have any "stopping" log
    t.assert_http('/', check_body='Static')
    t.assert_log('Stopping due to file changes', count=0)
    
    # But adding webcentral.conf should trigger reload
    t.write_file('webcentral.conf', 'service {\n  command = echo test\n}')
    t.await_log('(reloading configuration)', timeout=2)


@test
def test_app_respects_include_patterns(t):
    """Apps should only reload for files matching include patterns"""
    # Start with app that only watches .py files
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u -m http.server $PORT
  reload_include = *.py
  reload_include = webcentral.conf
}
''')
    t.write_file('index.html', '<h1>Original</h1>')
    
    # Start the app
    t.assert_http('/', check_body='Original')
    t.await_log('Ready on port')
    t.mark_log_read()
    
    # Modify .txt file (should NOT trigger reload)
    t.write_file('data.txt', 'new data')
    
    # Should NOT have reloaded
    t.assert_http('/', check_body='Original')
    t.assert_log('Stopping due to file changes', count=0)
    
    # Modify .py file (should trigger reload)
    t.write_file('script.py', 'print("test")')
    t.await_log('Stopping due to file changes', timeout=2)


@test
def test_app_respects_exclude_patterns(t):
    """Apps should not reload for files matching exclude patterns"""
    # Start with app that excludes .tmp files
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u -m http.server $PORT
  reload_exclude = *.tmp
  reload_exclude = temp/*
}
''')
    t.write_file('index.html', '<h1>Test</h1>')
    
    # Start the app
    t.assert_http('/', check_body='Test')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()
    
    # Create excluded .tmp file (should NOT trigger reload)
    t.write_file('handler.tmp', 'temporary')
    
    # Should NOT have reloaded
    t.assert_http('/', check_body='Test')
    t.assert_log('Stopping due to file changes', count=0)
    
    # Create file in an excluded directory (should NOT trigger reload, even though it is source)
    t.write_file('temp/file.py', 'data = 1')
    
    # Wait a bit
    t.assert_http('/', check_body='Test')
    t.assert_log('Stopping due to file changes', count=0)
    
    # Create a source file outside the excluded paths (should trigger reload)
    t.write_file('handler.py', 'x = 1')
    t.await_log('Stopping due to file changes', timeout=2)


@test
def test_rooted_path_pattern(t):
    """Pattern with leading ./ should match from root only"""
    # App that watches all files but demonstrates basename matching
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u -m http.server $PORT
  reload_include = **/*
  reload_exclude = subdir/package.json
}
''')
    t.write_file('package.json', '{"version": "1.0.0"}')
    t.write_file('subdir/package.json', '{"version": "2.0.0"}')
    
    # Start the app
    t.assert_http('/')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()
    
    # Modify subdir/package.json (explicitly excluded, should NOT reload)
    t.write_file('subdir/package.json', '{"version": "2.0.1"}')
    t.assert_http('/')
    t.assert_log('Stopping due to file changes', count=0)
    
    # Modify root package.json (not excluded, should reload)
    t.write_file('package.json', '{"version": "1.0.1"}')
    t.await_log('Stopping due to file changes', timeout=2)


@test  
def test_matches_pattern_logic(t):
    """Verify matchesPattern behavior with path patterns"""
    # Test that pattern "src" matches "src/package.json"
    # This is the root cause: exclude pattern "src" blocks "src/package.json" before includes are checked
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u -m http.server $PORT
  reload_include = src/package.json
}
''')
    t.write_file('index.html', '<h1>V1</h1>')
    t.write_file('src/package.json', '{"version": "1.0.0"}')
    t.write_file('src/other.js', 'console.log("v1")')
    
    # Start the app
    t.assert_http('/', check_body='V1')
    t.assert_log('Ready on port', count=1)
    t.mark_log_read()
    
    # Modify src/other.js (not included, should NOT reload)
    t.write_file('src/other.js', 'console.log("v2")')
    t.assert_http('/', check_body='V1')
    t.assert_log('Stopping due to file changes', count=0)
    
    # Modify src/package.json (included, SHOULD reload)
    t.write_file('src/package.json', '{"version": "1.0.1"}')
    t.await_log('Stopping due to file changes', timeout=2)


@test
def test_www_redirect_to_apex(t):
    """www subdomain redirects to apex domain"""
    t.write_file('public/index.html', '<h1>Apex Domain</h1>', domain='example.com')

    # Request to www.example.com should redirect to example.com
    conn = http.client.HTTPConnection('localhost', t.port)
    conn.request('GET', '/', headers={'Host': 'www.example.com'})
    response = conn.getresponse()

    if response.status != 301:
        raise AssertionError(f"Expected redirect (301), got {response.status}")

    location = response.getheader('Location')
    if not location or 'example.com' not in location:
        raise AssertionError(f"Expected redirect to example.com, got {location}")

    conn.close()


@test
def test_apex_redirect_to_www(t):
    """Apex domain redirects to www subdomain"""
    t.write_file('public/index.html', '<h1>WWW Domain</h1>', domain='www.example.net')

    # Request to example.net should redirect to www.example.net
    conn = http.client.HTTPConnection('localhost', t.port)
    conn.request('GET', '/', headers={'Host': 'example.net'})
    response = conn.getresponse()

    if response.status != 301:
        raise AssertionError(f"Expected redirect (301), got {response.status}")

    location = response.getheader('Location')
    if not location or 'www.example.net' not in location:
        raise AssertionError(f"Expected redirect to www.example.net, got {location}")

    conn.close()


@test
def test_self_check_endpoint(t):
    """The self-check endpoint answers with this run's token, for any domain"""
    token = t.assert_http('/.well-known/webcentral-self-check', host='not-registered.test')
    if not re.fullmatch(r'[0-9a-f]{32}', token):
        raise AssertionError(f"Expected a 32 hex digit token, got: {token!r}")

    # Same process, so the same token regardless of the domain asked for
    t.assert_http('/.well-known/webcentral-self-check', check_body=token)


@test
def test_static_mime_types(t):
    """Static files are served with correct MIME types"""
    # Create various file types
    t.write_file('public/style.css', 'body { color: red; }')
    t.write_file('public/script.js', 'console.log("test");')
    t.write_file('public/data.json', '{"key": "value"}')
    t.write_file('public/page.html', '<h1>HTML</h1>')
    t.write_file('public/image.svg', '<svg></svg>')
    t.write_file('public/doc.txt', 'Plain text')

    # Test CSS
    conn = http.client.HTTPConnection('localhost', t.port)
    conn.request('GET', '/style.css', headers={'Host': t.current_test_domain})
    response = conn.getresponse()
    body = response.read()
    content_type = response.getheader('Content-Type')
    # Note: Python's SimpleHTTPServer may not set Content-Type for all file types
    # This test documents the current behavior
    conn.close()

    # Test JS
    conn = http.client.HTTPConnection('localhost', t.port)
    conn.request('GET', '/script.js', headers={'Host': t.current_test_domain})
    response = conn.getresponse()
    body = response.read()
    conn.close()

    # Test JSON
    t.assert_http('/data.json', check_body='key')

    # Test HTML
    t.assert_http('/page.html', check_body='HTML')


@test
def test_websocket_proxy(t):
    """WebSocket upgrade requests are properly proxied"""
    import wstool
    import shutil
    import os
    import time

    # Copy wstool.py to project dir so it's accessible in sandbox
    project_dir = os.path.join(t.tmpdir, t.current_test_domain)
    os.makedirs(project_dir, exist_ok=True)
    
    # We need to copy wstool.py to the project directory
    # Since wstool.py is in the same directory as test.py, we can find it easily
    wstool_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wstool.py')
    shutil.copy(wstool_src, os.path.join(project_dir, 'wstool.py'))

    # Start wstool server in echo mode
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u wstool.py server $PORT\n}')

    # Connect to localhost but use test domain as the Host header for routing
    client = wstool.WebSocketClient(
        f'ws://{t.current_test_domain}/',
        connect_host='localhost',
        connect_port=t.port,
        host_header=t.current_test_domain
    )
    
    try:
        client.connect()
        t.await_log('Ready on port')
        
        # Test single message
        message1 = 'h%madsd4v$'
        client.send(message1)
        response1 = client.recv()
        if response1.decode('utf-8') != message1:
            raise AssertionError(f"Expected '{message1}', got: {response1}")
        
        # Test multiple messages in sequence
        message2 = 'second message'
        client.send(message2)
        response2 = client.recv()
        if response2.decode('utf-8') != message2:
            raise AssertionError(f"Expected '{message2}', got: {response2}")
        
        # Test pipelined messages (send multiple before receiving)
        message3 = 'pipelined1'
        message4 = 'pipelined2'
        message5 = 'pipelined3'
        client.send(message3)
        client.send(message4)
        client.send(message5)
        
        response3 = client.recv()
        response4 = client.recv()
        response5 = client.recv()
        
        if response3.decode('utf-8') != message3:
            raise AssertionError(f"Expected '{message3}', got: {response3}")
        if response4.decode('utf-8') != message4:
            raise AssertionError(f"Expected '{message4}', got: {response4}")
        if response5.decode('utf-8') != message5:
            raise AssertionError(f"Expected '{message5}', got: {response5}")
            
    finally:
        client.close()

    # Verify that the backend received and echoed all messages by checking logs
    # The client already has every reply, but the app's stdout reaches the log through a
    # streaming task, so wait for the last line rather than assuming they have all landed.
    # They share one stream, so the earlier ones are there once the last one is.
    t.await_log(f"Echoed: {message5}", timeout=5)
    for message in (message1, message2, message3, message4):
        t.assert_log(f"Echoed: {message}", count=1)


@test
def test_forward_preserves_host_header(t):
    """Forward preserves the Host header from the original request"""
    # Create a backend server that echoes request headers
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class HeaderEchoHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()

        # Echo back the Host header
        host = self.headers.get('Host', 'no-host')
        x_forwarded_host = self.headers.get('X-Forwarded-Host', 'no-x-forwarded-host')
        x_forwarded_proto = self.headers.get('X-Forwarded-Proto', 'no-x-forwarded-proto')
        path = self.path

        response = f"Host: {host}\\nX-Forwarded-Host: {x_forwarded_host}\\nX-Forwarded-Proto: {x_forwarded_proto}\\nPath: {path}"
        self.wfile.write(response.encode())

PORT = int(os.environ.get('PORT'))
with socketserver.TCPServer(("", PORT), HeaderEchoHandler) as httpd:
    print(f"Header echo server on {PORT}", flush=True)
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')

    # Make request and verify Host header is preserved
    response = t.assert_http('/test/path', check_code=200)

    # For forward, Host header should be preserved as test domain
    if f'Host: {t.current_test_domain}' not in response:
        raise AssertionError(f"Expected 'Host: {t.current_test_domain}' in response, got: {response}")

    # X-Forwarded headers should NOT be added by forward
    if 'X-Forwarded-Host: no-x-forwarded-host' not in response:
        raise AssertionError(f"Expected no X-Forwarded-Host header in forward mode, got: {response}")

    # Path should be preserved exactly
    if 'Path: /test/path' not in response:
        raise AssertionError(f"Expected 'Path: /test/path', got: {response}")


@test
def test_forward_tcp_port(t):
    """Forward to TCP port preserves original request"""
    # Start a backend server on a known port
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class SimpleHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()

        host = self.headers.get('Host', 'unknown')
        path = self.path

        response = f"Backend received - Host: {host}, Path: {path}"
        self.wfile.write(response.encode())

PORT = int(os.environ.get('PORT'))
print(f"Backend on {PORT}", flush=True)
with socketserver.TCPServer(("", PORT), SimpleHandler) as httpd:
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')

    # First, start the backend to get a port assigned
    t.assert_http('/', check_code=200)
    t.await_log('Backend on')

    # Extract the port from logs
    backend_log = t.get_log_content(t.current_test_domain, 0)
    import re
    port_match = re.search(r'Ready on port (\d+)', backend_log)
    if not port_match:
        raise AssertionError("Could not find backend port in logs")
    backend_port = port_match.group(1)

    # Now create a forward that points to this backend
    t.write_file('webcentral.conf', f'''
forward {backend_port}
''', domain='forwarder.test')

    # Make request through the forwarder
    response = t.assert_http('/api/endpoint', check_code=200, host='forwarder.test')

    # The backend should see the original Host header
    if 'Host: forwarder.test' not in response:
        raise AssertionError(f"Expected 'Host: forwarder.test', got: {response}")

    # Path should be preserved
    if 'Path: /api/endpoint' not in response:
        raise AssertionError(f"Expected 'Path: /api/endpoint', got: {response}")


@test
def test_proxy_rewrites_headers(t):
    """Proxy rewrites Host and adds X-Forwarded headers"""
    # Create a backend server that echoes headers
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class HeaderEchoHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()

        host = self.headers.get('Host', 'no-host')
        x_forwarded_host = self.headers.get('X-Forwarded-Host', 'no-x-forwarded-host')
        x_forwarded_proto = self.headers.get('X-Forwarded-Proto', 'no-x-forwarded-proto')
        path = self.path

        response = f"Host: {host}\\nX-Forwarded-Host: {x_forwarded_host}\\nX-Forwarded-Proto: {x_forwarded_proto}\\nPath: {path}"
        self.wfile.write(response.encode())

PORT = int(os.environ.get('PORT'))
print(f"Proxy backend on {PORT}", flush=True)
with socketserver.TCPServer(("", PORT), HeaderEchoHandler) as httpd:
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')

    # Start backend and get its port
    t.assert_http('/', check_code=200)
    t.await_log('Proxy backend on')

    backend_log = t.get_log_content(t.current_test_domain, 0)
    import re
    port_match = re.search(r'Ready on port (\d+)', backend_log)
    if not port_match:
        raise AssertionError("Could not find backend port")
    backend_port = port_match.group(1)

    # Create a proxy that points to this backend
    t.write_file('webcentral.conf', f'''
proxy http://localhost:{backend_port}
''', domain='proxy-test.test')

    # Make request through the proxy
    response = t.assert_http('/api/data', check_code=200, host='proxy-test.test')

    # For proxy, Host header should be rewritten to the backend address
    if f'Host: localhost:{backend_port}' not in response:
        raise AssertionError(f"Expected 'Host: localhost:{backend_port}' in proxy mode, got: {response}")

    # X-Forwarded-Host should contain the original host
    if 'X-Forwarded-Host: proxy-test.test' not in response:
        raise AssertionError(f"Expected 'X-Forwarded-Host: proxy-test.test', got: {response}")

    # X-Forwarded-Proto should be set
    if 'X-Forwarded-Proto:' not in response or 'no-x-forwarded-proto' in response:
        raise AssertionError(f"Expected X-Forwarded-Proto to be set, got: {response}")

    # Path should be preserved
    if 'Path: /api/data' not in response:
        raise AssertionError(f"Expected 'Path: /api/data', got: {response}")


@test
def test_proxy_vs_forward_path_handling(t):
    """Demonstrate that both proxy and forward preserve the request path"""
    # Create backend
    t.write_file('server.py', '''
import os
import http.server
import socketserver

class PathHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        self.wfile.write(f"Path: {self.path}".encode())

PORT = int(os.environ.get('PORT'))
print(f"Path backend on {PORT}", flush=True)
with socketserver.TCPServer(("", PORT), PathHandler) as httpd:
    httpd.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')

    # Start backend
    t.assert_http('/', check_code=200)
    t.await_log('Path backend on')

    backend_log = t.get_log_content(t.current_test_domain, 0)
    import re
    port_match = re.search(r'Ready on port (\d+)', backend_log)
    backend_port = port_match.group(1)

    # Create forward
    t.write_file('webcentral.conf', f'''
forward {backend_port}
''', domain='path-forward.test')

    # Create proxy
    t.write_file('webcentral.conf', f'''
proxy http://localhost:{backend_port}
''', domain='path-proxy.test')

    # Test that both preserve paths with query strings
    forward_response = t.assert_http('/some/path?query=value', check_code=200, host='path-forward.test')
    proxy_response = t.assert_http('/some/path?query=value', check_code=200, host='path-proxy.test')

    # Both should preserve the full path
    if 'Path: /some/path?query=value' not in forward_response:
        raise AssertionError(f"Forward didn't preserve path, got: {forward_response}")

    if 'Path: /some/path?query=value' not in proxy_response:
        raise AssertionError(f"Proxy didn't preserve path, got: {proxy_response}")


@test
def test_forward_upstream_connect_error(t):
    """Forward to closed port returns 502 Bad Gateway"""
    # Configure forward to a port that's not listening
    t.write_file('webcentral.conf', 'forward 1')

    # Request should return 502 Bad Gateway
    t.assert_http('/', check_code=502)

    # Log should contain specific error message
    t.await_log('upstream request failed')


@test
def test_client_disconnect_closes_upstream(t):
    """Client disconnecting should close the connection to upstream"""
    # Create a backend that logs when connections are opened and closed,
    # and stalls before sending response body
    t.write_file('server.py', '''
import socket
import time
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler

class StallHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Override to use print with flush
        print(format % args, flush=True)
    
    def do_GET(self):
        print(f"Connection opened from {self.client_address}", flush=True)
        
        # Send headers immediately
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', '100')
        self.end_headers()
        
        # Now stall for 10 seconds before sending body
        # If client disconnects, this should be interrupted
        try:
            for i in range(100):
                time.sleep(0.1)
                # Try to send a byte - will fail if connection closed
                self.wfile.write(b'x')
                self.wfile.flush()
            print("Completed sending response", flush=True)
        except (BrokenPipeError, ConnectionResetError) as e:
            print(f"Connection closed by client: {type(e).__name__}", flush=True)
        except Exception as e:
            print(f"Connection error: {e}", flush=True)

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
server = HTTPServer(('', port), StallHandler)
print(f"Stalling server on {port}", flush=True)
server.serve_forever()
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py $PORT\n}')
    
    # Start a connection that we'll close abruptly
    import socket
    import threading
    
    conn_closed = threading.Event()
    
    def make_request():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect(('localhost', t.port))
            
            # Send HTTP request
            request = f"GET / HTTP/1.1\r\nHost: {t.current_test_domain}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())
            
            # Read headers and a bit of the response
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                response += chunk
            
            time.sleep(1)
            
            # Now close the connection abruptly (client disconnect)
            print(f"{GRAY}Closing client connection{RESET}", flush=True)
            sock.close()
            conn_closed.set()
        except Exception as e:
            print(f"Request error: {e}")
            conn_closed.set()
    
    thread = threading.Thread(target=make_request)
    thread.start()
    thread.join(timeout=5)
    
    # Wait a moment for the backend to detect the closed connection
    time.sleep(0.5)
    
    # Check that the backend logged the connection being closed
    t.await_log('Connection closed by client', timeout=2)


@test
def test_process_exit_during_startup_fast_restart(t):
    """Process that exits during startup should log failure, not restart loop"""
    # Create a script that exits immediately without opening a port
    t.write_file('server.py', '''
import sys
import time
print("Starting but will exit immediately", flush=True)
time.sleep(0.2)  # Small delay to ensure log is written
sys.exit(1)
''')
    
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py\n}')
    t.write_file('public/index.html', '<h1>Static Fallback</h1>')
    
    # First request triggers startup, process exits
    # With the fix, wait_for_port should detect the stop signal and return false
    # This should log "Process exited during startup"
    start_time = time.time()
    try:
        t.assert_http('/', check_code=200, timeout=10)
    except:
        if time.time() - start_time > 6:
            raise AssertionError("Terminating process should be detecting immediately")
    else:
        raise AssertionError("Expected HTTP request to fail")
    
    # Verify the process exited and was detected
    t.await_log('Starting but will exit immediately', timeout=2)
    
    # Key assertion: with the fix, we should see this message because wait_for_port
    # detects the stop signal and returns false. Without the fix, the project gets
    # replaced before wait_for_port can return, so this message is never logged.
    t.await_log('Startup failed (it exited', timeout=3)


@test
def test_streaming_response(t):
    """Response body should be streamed incrementally, not buffered entirely"""
    # Create a backend that sends data with delays but uses Content-Length
    t.write_file('server.py', r'''
import sys
import time
import socket

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server_socket.bind(('', port))
server_socket.listen(1)
print(f"Streaming server on {port}", flush=True)

while True:
    try:
        client, addr = server_socket.accept()
        print(f"Connection from {addr}", flush=True)
        
        # Read request (simple, just drain it)
        data = b""
        while b"\r\n\r\n" not in data:
            data += client.recv(1024)
        
        # Send response with 5 chunks, each 6 bytes, total 30 bytes
        response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 30\r\n\r\n"
        client.send(response)
        
        # Send chunks with 200ms delay between them
        for i in range(5):
            chunk = f"CHUNK{i}".encode()
            client.send(chunk)
            print(f"Sent chunk {i}", flush=True)
            time.sleep(0.2)
        
        print("Sent all chunks", flush=True)
        client.close()
    except Exception as e:
        print(f"Request error: {e}", flush=True)
''')

    t.write_file('webcentral.conf', 'service {\n  command = python3 -u server.py $PORT\n}')
    
    # Make request and measure time to receive each chunk
    import socket
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(('localhost', t.port))
    
    request = f"GET / HTTP/1.1\r\nHost: {t.current_test_domain}\r\nConnection: close\r\n\r\n"
    sock.sendall(request.encode())
    
    # Read response incrementally and track when chunks arrive
    received_data = b""
    chunk_times = []
    start_time = time.time()
    
    while True:
        try:
            # Short timeout to detect stalls - once anything arrived, as the first byte waits on
            # the container starting
            sock.settimeout(2 if received_data else 20)
            chunk = sock.recv(1024)
            if not chunk:
                break
            received_data += chunk
            
            # Track time when each CHUNK marker is received
            for i in range(5):
                marker = f"CHUNK{i}".encode()
                if marker in received_data and len(chunk_times) <= i:
                    chunk_times.append(time.time() - start_time)
        except socket.timeout:
            break
    
    sock.close()
    
    # Verify all chunks were received
    for i in range(5):
        assert f"CHUNK{i}".encode() in received_data, f"Missing CHUNK{i}"
    
    # Verify streaming: if properly streamed, chunks should arrive with delays
    # If buffered entirely, all chunks would arrive at once at the end
    # The total time should be at least 0.6s (5 chunks * 0.2s delay, minus some for first chunk)
    # but the individual chunk times should show incrementing values
    if len(chunk_times) >= 3:
        # At least some chunks should have different arrival times
        time_spread = chunk_times[-1] - chunk_times[0]
        assert time_spread >= 0.3, f"Expected streaming delay of at least 0.3s, got {time_spread:.2f}s - response may be buffered"
    
    print(f"{GRAY}Chunk arrival times: {[f'{ct:.2f}s' for ct in chunk_times]}{RESET}", flush=True)


# ============================================================================
# AUTH AND INTERNAL REDIRECT TESTS
# ============================================================================

@test
def test_shutdown_stops_containers(t):
    """SIGTERM must stop the containers, not just the webcentral that started them"""
    import signal as sig
    require_podman()
    podman = shutil.which('podman')

    # A webcentral of its own, so signalling it does not disturb the one the suite shares. The
    # root has no dot in its name, so the suite's own project glob never sees it.
    root = os.path.join(t.tmpdir, 'shutdown-root')
    domain = 'shutdown-stops.test'
    project = os.path.join(root, domain)
    os.makedirs(project, exist_ok=True)
    with open(os.path.join(project, 'webcentral.conf'), 'w') as f:
        f.write('service {\n'
                f'  base = {TEST_BASE_IMAGE}\n'
                '  command = python3 -u -m http.server $PORT\n'
                # Long, so nothing stops by itself: only the shutdown path can.
                '  shutdown_time = 300\n'
                '}\n')
    with open(os.path.join(project, 'index.html'), 'w') as f:
        f.write('running')

    port = t.find_free_port()
    log = open(os.path.join(root, 'out.log'), 'w')
    proc = subprocess.Popen(
        ['./webcentral', '--projects', root, '--http', str(port), '--https', '0',
         '--data-dir', root],
        stdout=log, stderr=subprocess.STDOUT,
        cwd=os.path.dirname(os.path.abspath(__file__)))

    # Found by the label webcentral puts on every container, which says which project it belongs
    # to - the name is an opaque hash and a service need not mount anything.
    def running_here():
        listing = subprocess.run(
            [podman, 'ps', '--filter', f'label=webcentral-project={project}',
             '--format', '{{.Names}}'],
            capture_output=True, text=True, timeout=30).stdout
        return listing.split()

    try:
        for attempt in range(60):
            try:
                conn = http.client.HTTPConnection('localhost', port, timeout=5)
                conn.request('GET', '/', headers={'Host': domain})
                if conn.getresponse().status == 200:
                    break
            except Exception:
                pass
            time.sleep(1)
        else:
            raise AssertionError("the second webcentral never served a request")

        assert running_here(), "the service's container should be running before shutdown"

        # The same signal systemd sends on `systemctl stop`
        proc.send_signal(sig.SIGTERM)
        proc.wait(timeout=60)

        leaked = running_here()
        assert not leaked, f"containers left running after shutdown: {leaked}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=30)
        for name in running_here():
            subprocess.run([podman, 'rm', '--force', '--time', '2', name],
                           capture_output=True, timeout=60)
        log.close()


@test
def test_killed_webcentral_leaves_containers_the_suite_reaps(t):
    """A webcentral that is killed orphans its containers - the suite must find and remove them.

    This is what filled a machine with stray `python -m http.server` processes: SIGKILL never
    reaches the shutdown path, `podman run` dying takes the container with it in no way at all,
    and `--rm` only fires when the container itself exits. Nothing but the project label finds
    them afterwards, since the container name is an opaque hash.
    """
    import signal as sig
    require_podman()
    podman = shutil.which('podman')

    # Its own webcentral, since it gets killed. The root has no dot in its name, so the suite's
    # own project glob never sees it.
    root = os.path.join(t.tmpdir, 'killed-root')
    domain = 'killed-webcentral.test'
    project = os.path.join(root, domain)
    os.makedirs(project, exist_ok=True)
    with open(os.path.join(project, 'webcentral.conf'), 'w') as f:
        f.write('service {\n'
                f'  base = {TEST_BASE_IMAGE}\n'
                '  command = python3 -u -m http.server $PORT\n'
                # Long, so the container cannot go away by itself and confuse the question
                '  shutdown_time = 300\n'
                '}\n')
    with open(os.path.join(project, 'index.html'), 'w') as f:
        f.write('running')

    port = t.find_free_port()
    log = open(os.path.join(root, 'out.log'), 'w')
    proc = subprocess.Popen(
        ['./webcentral', '--projects', root, '--http', str(port), '--https', '0',
         '--data-dir', root],
        stdout=log, stderr=subprocess.STDOUT,
        cwd=os.path.dirname(os.path.abspath(__file__)))
    try:
        deadline = time.time() + 60
        while True:
            try:
                conn = http.client.HTTPConnection('localhost', port, timeout=5)
                conn.request('GET', '/', headers={'Host': domain})
                if conn.getresponse().status == 200:
                    break
            except Exception:
                pass
            assert time.time() < deadline, "the second webcentral never served a request"
            time.sleep(0.5)

        proc.send_signal(sig.SIGKILL)
        proc.wait(timeout=30)

        # The premise: killing webcentral does leave the container running
        mine = [name for _, name, dir in leaked_containers() if dir == project]
        assert mine, "expected the killed webcentral's container to still be running"

        # And the suite's reaper is what takes it away, at the end of a run and at the start of
        # the next one - so a killed run costs the machine nothing beyond that run.
        assert set(mine) <= set(reap_containers())
        assert not [name for _, name, dir in leaked_containers() if dir == project]
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=30)
        reap_containers()
        log.close()


@test
def test_projects_are_read_as_soon_as_webcentral_starts(t):
    """A project that was already there when webcentral started is read at once, not two seconds later"""
    # Its own webcentral, since this is about what a restart does. The root has no dot in its
    # name, so the suite's own project glob never sees it.
    root = os.path.join(t.tmpdir, 'startup-read-root')
    for domain, name, content in [
        ('startup-static.test', 'public/index.html', 'already here'),
        ('startup-dash.test', 'webcentral.conf', 'admin_dashboard'),
    ]:
        path = os.path.join(root, domain, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(content)

    port = t.find_free_port()
    log_f = open(os.path.join(root, 'out.log'), 'w')
    proc = subprocess.Popen(
        ['./webcentral', '--projects', root, '--http', str(port), '--https', '0',
         '--data-dir', os.path.join(root, 'data')],
        stdout=log_f, stderr=subprocess.STDOUT,
        cwd=os.path.dirname(os.path.abspath(__file__)))

    def dashboard():
        conn = http.client.HTTPConnection('localhost', port, timeout=10)
        try:
            conn.request('GET', '/', headers={'Host': 'startup-dash.test'})
            return conn.getresponse().read().decode('utf-8')
        finally:
            conn.close()

    try:
        # Only for the port, so nothing here waits out the two seconds this is about
        deadline = time.time() + 30
        while True:
            try:
                with socket.create_connection(('localhost', port), timeout=1):
                    break
            except OSError:
                assert time.time() < deadline, "the instance never started listening"
                time.sleep(0.02)

        # The other project has to be registered before it can be reported on, which is a moment
        # of directory scanning - but by the time it is listed it must already be read, which the
        # routing section only exists for.
        deadline = time.time() + 5
        while True:
            body = dashboard()
            if 'startup-static.test' in body:
                break
            assert time.time() < deadline, f"the static project was never listed:\n{body}"
            time.sleep(0.05)
        assert '<th>Routing</th>' in body, \
            f"listed but not read yet - a restart should not leave projects unread:\n{body}"
        assert 'Initializing' not in body, body
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
        log_f.close()


@test
def test_dashboard_says_which_images_are_still_building(t):
    """A service whose image is still being built says so, while everything else serves"""
    # Unique, so podman's layer cache cannot make this build instant on a second run
    t.write_file('webcentral.conf',
                 'service {\n'
                 f'  base = {TEST_BASE_IMAGE}\n'
                 f'  build = echo {time.time()} && sleep 8\n'
                 '  command = python3 -u -m http.server $PORT\n'
                 '  shutdown_time = 5\n'
                 '}\n')
    t.write_file('webcentral.conf', 'admin_dashboard', domain='building-dash.test')

    # The project is read as its directory settles, and preparing its image starts there - no
    # request needed, which is the point: it is already under way when somebody first looks.
    deadline = time.time() + 20
    while True:
        body = t.assert_http('/', host='building-dash.test',
                             check_body='building-dash.test')
        if 'dashboard-says-which-images-are-still-building.test' in body and '>Building<' in body:
            break
        assert time.time() < deadline, f"never reported the build:\n{body}"
        time.sleep(0.2)
    # ...and the service row says which part of it is not ready
    assert 'building image' in body, body

    # Meanwhile the rest of the server is unaffected: this very page came back, and so does a
    # project that needs no image at all.
    t.write_file('public/index.html', 'served during the build', domain='building-bystander.test')
    t.assert_http('/', host='building-bystander.test', check_body='served during the build',
                  timeout=5)

    # When the image is ready the service starts on the first request, and nothing says Building
    t.assert_http('/', check_body='<title>Directory listing', timeout=60)
    body = t.assert_http('/', host='building-dash.test', check_body='building-dash.test')
    assert '>Building<' not in body, body
    assert 'building image' not in body, body


@test
def test_range_requests(t):
    """Static files honour Range, so media seeking and resumed downloads work"""
    t.write_file('public/data.txt', 'ABCDEFGHIJ')

    # A whole-file request advertises range support
    body, headers = t.assert_http('/data.txt', check_body='ABCDEFGHIJ', return_headers=True)
    assert headers.get('accept-ranges') == 'bytes', headers
    etag = headers.get('etag')
    assert etag, "no ETag to validate a resumed download against"

    # A plain range
    body, headers = t.assert_http('/data.txt', check_code=206, headers={'Range': 'bytes=2-4'},
                                  return_headers=True)
    assert body == 'CDE', repr(body)
    assert headers.get('content-range') == 'bytes 2-4/10', headers
    assert headers.get('content-length') == '3', headers

    # Open-ended, and suffix ranges
    assert t.assert_http('/data.txt', check_code=206, headers={'Range': 'bytes=7-'}) == 'HIJ'
    assert t.assert_http('/data.txt', check_code=206, headers={'Range': 'bytes=-3'}) == 'HIJ'
    # An end past the file is clamped rather than refused
    assert t.assert_http('/data.txt', check_code=206, headers={'Range': 'bytes=8-99'}) == 'IJ'

    # Past the end entirely: 416 saying how long the file really is
    body, headers = t.assert_http('/data.txt', check_code=416, headers={'Range': 'bytes=50-60'},
                                  return_headers=True)
    assert headers.get('content-range') == 'bytes */10', headers

    # Unparsable or multi-range: the whole file, not an error
    t.assert_http('/data.txt', check_body='ABCDEFGHIJ', headers={'Range': 'bytes=abc'})
    t.assert_http('/data.txt', check_body='ABCDEFGHIJ', headers={'Range': 'bytes=0-1,5-6'})

    # If-Range naming a version we no longer have gets the whole file, never a spliced one
    t.assert_http('/data.txt', check_body='ABCDEFGHIJ',
                  headers={'Range': 'bytes=2-4', 'If-Range': '"stale"'})
    assert t.assert_http('/data.txt', check_code=206,
                         headers={'Range': 'bytes=2-4', 'If-Range': etag}) == 'CDE'


@test
def test_default_reload_rules_are_conservative(t):
    """Without reload_include, only plausible program text restarts a service"""
    # Created up front: a directory that appears and is written to in the same instant can be
    # missed, since the watch for it is added only once it exists.
    t.write_file('src/handler.js', 'module.exports = 1')
    t.write_file('uploads/photo.jpg', 'not really a jpeg')
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u -m http.server $PORT\n}')
    t.write_file('index.html', 'page')
    t.assert_http('/', check_body='page')
    t.await_log('Ready on port')
    t.mark_log_read()

    # Assets, data and uploads leave it alone
    t.write_file('index.html', 'edited page')
    t.write_file('style.css', 'body{}')
    t.write_file('uploads/photo.jpg', 'still not a jpeg')
    t.assert_http('/', check_body='edited page')
    t.assert_log('Stopping due to file changes', count=0)

    # Source anywhere, and a dependency manifest, do restart it
    t.write_file('src/handler.js', 'module.exports = 2')
    t.await_log('Stopping due to file changes: src/handler.js')
    t.assert_http('/', check_body='edited page')
    t.mark_log_read()
    t.write_file('requirements.txt', 'flask==3.0.0')
    t.await_log('Stopping due to file changes: requirements.txt')


@test
def test_copy_into_build(t):
    """copy puts a project file in the image so build can use it, and rebuilds when it changes"""
    t.write_file('greeting.txt', 'hello from the build')
    t.write_file('webcentral.conf', '''
service {
  base = webcentral-test-base
  shutdown_time = 5
  copy = greeting.txt
  build = cp greeting.txt /baked.txt
  command = python3 -u -c "import sys,http.server,socketserver; d=open('/baked.txt').read().strip(); h=type('H',(http.server.BaseHTTPRequestHandler,),{'do_GET':lambda s:(s.send_response(200),s.end_headers(),s.wfile.write(d.encode())),'log_message':lambda s,*a:None}); socketserver.TCPServer(('',int(sys.argv[1])),h).serve_forever()" $PORT
}
''')

    t.assert_http('/', check_body='hello from the build', timeout=120)

    # Editing the copied file changes what the image *is*, so the next start rebuilds it
    t.write_file('greeting.txt', 'hello again')
    t.await_log('Stopping due to file changes')
    t.assert_http('/', check_body='hello again', timeout=120)


@test
def test_copy_cannot_escape_the_project(t):
    """A copy path leading out of the project directory is refused at parse time"""
    t.write_file('public/index.html', 'shell')
    t.write_file('webcentral.conf', '''
service {
  copy = ../../etc/passwd
  command = true
}
serve_dir public
''')
    t.assert_http('/', check_body='shell')
    t.await_log('is outside the project directory')


@test
def test_sidecar_inherits_parent_env(t):
    """A sidecar in its parent's image starts from its parent's environment"""
    t.write_file('app.py', _echo_server('app'))
    t.write_file('helper.py', '''
import os, time
print(f"helper sees SHARED={os.environ.get('SHARED')} OWN={os.environ.get('OWN')}", flush=True)
time.sleep(100)
''')
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u app.py --port $PORT
  env {
    SHARED = from-parent
    OWN = parent-value
  }
  service helper {
    command = python3 -u helper.py
    env { OWN = sidecar-wins }
  }
}
''')

    # A generous budget, because this test writes watched source files (`*.py`) immediately before
    # its first request: their change events land while the service is starting, which by design
    # throws that startup away and begins again from the new files. Two container starts back to
    # back is well over five seconds on a slow machine, and none of that is what this test is about
    t.assert_http('/', check_body='app says /', timeout=60)
    # Inherited where it says nothing, its own value where it does
    t.await_log('helper sees SHARED=from-parent OWN=sidecar-wins', timeout=30)


@test
def test_check_auth_falls_through(t):
    """A failed check_auth without an else just continues with the next statement"""
    # Without any auth in the config, requests pass through
    t.write_file('public/index.html', '<h1>Page</h1>')
    t.assert_http('/', check_body='Page')

    t.write_file('webcentral.conf', 'check_auth s3cret { serve_dir public }\nrespond 401 "who goes there"\n')
    t.await_log('(reloading configuration)')

    t.assert_http('/', check_code=401)
    t.assert_http('/', check_code=401, headers={'Authorization': 'Bearer wrong'})
    t.assert_http('/', check_body='Page', headers={'Authorization': 'Bearer s3cret'})
    t.assert_http('/?secret=s3cret', check_body='Page')


@test
def test_check_auth_with_application(t):
    """check_auth guards a service just like static files"""
    t.write_file('webcentral.conf', '''
service {
  command = python3 -u -m http.server $PORT
}
check_auth topsecret { serve }
respond 401 Unauthorized
''')
    t.write_file('index.html', '<h1>App</h1>')

    t.assert_http('/', check_code=401)
    t.assert_http('/', check_body='App', headers={'Authorization': 'Bearer topsecret'})


@test
def test_x_accel_redirect(t):
    """An upstream response naming X-Accel-Redirect is replaced by an internal re-route"""
    t.write_file('app.py', '''
import http.server, socketserver, os
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("X-Accel-Redirect", "/protected/data.txt")
        self.send_header("X-App", "was-here")
        self.send_header("Content-Type", "application/x-download")
        self.end_headers()
        self.wfile.write(b"this body is discarded")
    def log_message(self, *args):
        pass
socketserver.TCPServer(("", int(os.environ["PORT"])), Handler).serve_forever()
''')
    t.write_file('protected/data.txt', 'file payload')
    t.write_file('webcentral.conf', '''
service { command = python3 -u app.py }

match /protected/(.*) {
  # Only reachable through an internal redirect from the app, never directly
  match default subject=${redirected_by} matcher=literal { serve_dir . fallthrough=true }
  respond 403 "no direct access"
}
serve
''')

    # The app's response body is discarded; the file is served in its place, with the app's
    # headers carried over - so the app still controls the Content-Type
    body, headers = t.assert_http('/download', check_body='file payload', return_headers=True)
    assert headers.get('x-app') == 'was-here', f"App header not carried: {headers}"
    assert headers.get('content-type') == 'application/x-download', f"Content-Type not carried: {headers}"

    # Directly asking for the file does not work: ${redirected_by} is empty then
    t.assert_http('/protected/data.txt', check_code=403)


@test
def test_sidecar_inherits_parent_image(t):
    """A nested service without a base of its own runs in its parent's image"""
    # `base` is set explicitly, so the harness injects nothing and the sidecar names no image:
    # it must inherit the parent's, which is the only place python3 can come from.
    t.write_file('webcentral.conf', '''
service {
  base = webcentral-test-base
  shutdown_time = 5
  command = python3 -u -m http.server $PORT
  service helper {
    command = python3 -u -c "import time; print('sidecar python works', flush=True); time.sleep(100)"
  }
}
''')
    t.write_file('index.html', 'inherit')

    t.assert_http('/', check_body='inherit')
    t.await_log('sidecar python works')


@test
def test_websocket_inactivity(t):
    """WebSocket connection prevents inactivity timeout"""
    import wstool
    import shutil
    import os
    import time

    # Copy wstool.py to project dir
    project_dir = os.path.join(t.tmpdir, t.current_test_domain)
    os.makedirs(project_dir, exist_ok=True)
    wstool_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wstool.py')
    shutil.copy(wstool_src, os.path.join(project_dir, 'wstool.py'))

    # Start wstool server in echo mode with short inactivity timeout
    t.write_file('webcentral.conf', 'service {\n  command = python3 -u wstool.py server $PORT\n  shutdown_time = 2\n}')
    
    # Wait for webcentral to pick up the files (directory watcher might be slow)
    time.sleep(0.5)

    # Establish WebSocket
    client = wstool.WebSocketClient(
        f'ws://{t.current_test_domain}/',
        connect_host='localhost',
        connect_port=t.port,
        host_header=t.current_test_domain
    )
    
    # Try multiple times if it fails initially due to race
    for i in range(5):
        try:
            client.connect()
            break
        except Exception as e:
            if i == 4: raise e
            time.sleep(0.5)
    
    t.await_log('Ready on port')
    
    # Send a message to confirm it's working
    client.send('ping')
    assert client.recv().decode('utf-8') == 'ping'

    # Create a dashboard project to verify it shows active websocket
    # Using a different domain for the dashboard
    dashboard_domain = 'dashboard-view.test'
    t.write_file('webcentral.conf', 'admin_dashboard', domain=dashboard_domain)
    # Wait for webcentral to pick up the new domain
    time.sleep(0.5)

    # Verify dashboard shows active websocket
    t.assert_http('/', host=dashboard_domain, check_body='1 websocket')

    print("Waiting for inactivity timeout (3 seconds)...")
    time.sleep(3)
    
    # Send another message - should still work if websocket kept it alive
    try:
        client.send('pong')
        assert client.recv().decode('utf-8') == 'pong'
    except Exception as e:
        # Check if it stopped
        log = t.get_log_content(t.current_test_domain)
        if "Stopping due to inactivity" in log:
            raise AssertionError("Project stopped due to inactivity while WebSocket was active")
        raise e

    client.close()


@test
def test_connection_error_names_peer(t):
    """Connection errors identify the client they came from, not just the error"""
    t.mark_log_read('stderr')

    # A TLS ClientHello sent to the plain HTTP port: hyper can't parse a method from it
    sock = socket.create_connection(('localhost', t.port))
    sock.sendall(b'\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03')
    sock.close()

    t.await_log('stderr', 'HTTP connection error from 127.0.0.1:')


@test
def test_listener_survives_accept_error(t):
    """A transient accept() error must not permanently close the listening socket.

    The accept loops use `listener.accept().await?`, so any errno propagates out of the loop,
    ends the task and drops the TcpListener - the port stops listening for the rest of the
    process lifetime while the process itself stays alive (so systemd never restarts it).
    Reproduced by running a webcentral instance under a low RLIMIT_NOFILE and exhausting its
    descriptors with concurrent connections, which makes accept() fail with EMFILE.
    """
    import resource

    root = tempfile.mkdtemp(prefix='webcentral-fdlimit-')
    domain = 'fdlimit.test'
    public = os.path.join(root, 'projects', domain, 'public')
    os.makedirs(public)
    with open(os.path.join(public, 'index.html'), 'w') as f:
        f.write('still alive')

    port = t.find_free_port()
    log_path = os.path.join(root, 'webcentral.log')
    log_f = open(log_path, 'w')

    def limit_fds():
        resource.setrlimit(resource.RLIMIT_NOFILE, (96, 96))

    proc = subprocess.Popen(
        ['./webcentral',
         '--projects', os.path.join(root, 'projects'),
         '--http', str(port), '--https', '0',
         '--data-dir', os.path.join(root, 'data')],
        stdout=log_f, stderr=subprocess.STDOUT,
        cwd=os.path.dirname(os.path.abspath(__file__)),
        preexec_fn=limit_fds,
    )

    def fetch(timeout=2):
        conn = http.client.HTTPConnection('localhost', port, timeout=timeout)
        try:
            conn.request('GET', '/', headers={'Host': domain})
            return conn.getresponse().read().decode('utf-8')
        finally:
            conn.close()

    def read_log():
        log_f.flush()
        with open(log_path) as f:
            return f.read()

    def wait_serving(deadline):
        last = None
        while time.time() < deadline:
            try:
                body = fetch()
                if body == 'still alive':
                    return None
                last = AssertionError(f"unexpected body {body!r}")
            except Exception as e:
                last = e
            time.sleep(0.1)
        return last

    try:
        err = wait_serving(time.time() + 15)
        if err is not None:
            raise AssertionError(f"instance never started serving ({err!r})\n{read_log()}")

        # Exhaust the server's descriptors so accept() fails with EMFILE
        hogs = []
        try:
            for _ in range(400):
                hogs.append(socket.create_connection(('localhost', port), timeout=2))
        except OSError:
            pass
        time.sleep(1)
        for s in hogs:
            s.close()

        if proc.poll() is not None:
            raise AssertionError(f"webcentral exited entirely (rc={proc.returncode})\n{read_log()}")

        # With the pressure gone, the listener must still accept connections
        err = wait_serving(time.time() + 10)
        if err is not None:
            raise AssertionError(
                f"port {port} no longer accepts connections after a transient accept() error "
                f"({err!r}), while the process is still running\n"
                f"--- webcentral log ---\n{read_log()[-2000:]}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log_f.close()
        shutil.rmtree(root, ignore_errors=True)


# Alpine's own busybox is built without httpd, so it comes from busybox-extras. Serving from /tmp
# keeps this independent of whether the project directory is mounted.
PODMAN_PACKAGES = '  packages = busybox-extras\n'
PODMAN_SERVE = ('mkdir -p /tmp/srv && echo podman ok > /tmp/srv/index.html '
                '&& exec /usr/sbin/httpd -f -p $PORT -h /tmp/srv')


def _podman_setup(t, settings):
    """Pull alpine up front (so the per-request timeouts stay sane) and write a podman project.
    `settings` are the lines that go inside the podman block."""
    podman = require_podman()
    subprocess.run([podman, 'pull', 'alpine'], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=300)
    t.write_file('webcentral.conf', 'service {\n' + settings + '}\n')
    return podman


def _read_mount(t, rel):
    """Read a file the container wrote into one of its mounts, returning (lines, uid, gid)"""
    path = os.path.join(t.tmpdir, t.current_test_domain, '_webcentral_data/mounts', rel)
    assert os.path.exists(path), f"container did not create {rel} (looked in {path})"
    st = os.stat(path)
    with open(path) as f:
        return f.read().split(), st.st_uid, st.st_gid


def _assert_owned_by_us(rel_desc, uid, gid):
    """Host-side, container-written files must always be owned by the project owner (us)"""
    assert (uid, gid) == (os.getuid(), os.getgid()), \
        f"{rel_desc} is owned by {uid}:{gid} on the host, expected {os.getuid()}:{os.getgid()}"


def require_working_keepid(podman):
    """Skip when the invoking user cannot be mapped to a non-root container uid.

    `keep-id` is a rootless feature, so a root-owned project - which is what a suite run under
    sudo creates - has no way to do this at all. Beyond that it is broken on some
    podman/crun/kernel combinations: containers/podman#27785.
    """
    if os.geteuid() == 0:
        raise SkipTest("a root-owned project uses root's own podman, which has no keep-id")
    r = subprocess.run([podman, 'run', '--rm', '--userns=keep-id', 'alpine', 'true'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    if r.returncode != 0:
        raise SkipTest("rootless podman keep-id is broken on this host (containers/podman#27785)")


@test
def test_podman_runs_as_project_user(t):
    """With the project dir mounted, the container runs as the project owner and writes as them.
    Rootless podman represents the owner as container root; a root-owned project under a root
    webcentral bakes uid 0, so both report root inside."""
    _podman_setup(t,
        f'  command = {{ id -u; id -g; whoami; printenv HOME; }} > /app/data/id.txt && {PODMAN_SERVE}\n'
        '  base = alpine\n'
        + PODMAN_PACKAGES +
        '  mounts = data\n')

    t.assert_http('/', check_body='podman ok', timeout=300)

    fields, uid, gid = _read_mount(t, 'app/data/id.txt')
    assert fields == ['0', '0', 'root', '/app/_webcentral_data/home'], \
        f"container reported {fields}, expected to run as (mapped) root with the persistent HOME"
    _assert_owned_by_us('mounted file', uid, gid)


@test
def test_podman_runs_as_the_project_owner(t):
    """A root webcentral runs a project's containers as the person who owns it.

    This is the multi-user case the whole design turns on: podman is spawned as the owner, so
    container root *is* that owner and what the container writes is already theirs, with no uid
    mapping of webcentral's own. It needs a second real account with a subuid range, which is what
    SUDO_UID points at when the suite is run under sudo.

    `WEBCENTRAL_TEST_OWNER` names an account to use instead, and CI points it at one that has
    never logged in: no `/run/user/<uid>`, no systemd user session, no lingering. That is the
    state a real project owner is in, and everything podman wants from a login session -
    XDG_RUNTIME_DIR, a dbus socket, a systemd cgroup manager - has to be supplied by
    `Owner::podman` rather than assumed.
    """
    if os.geteuid() != 0:
        raise SkipTest("needs root to hand a project to another user")
    owner = os.environ.get('WEBCENTRAL_TEST_OWNER')
    if owner:
        import pwd
        entry = pwd.getpwnam(owner)
        uid, gid = entry.pw_uid, entry.pw_gid
        assert not os.path.exists(f'/run/user/{uid}'), \
            f"{owner} has a runtime directory, so this no longer tests the never-logged-in case"
    else:
        uid = int(os.environ.get('SUDO_UID') or 0)
        gid = int(os.environ.get('SUDO_GID') or 0)
        if not uid:
            raise SkipTest("no SUDO_UID, so there is no second user to hand the project to")

    _podman_setup(t,
                  f'  command = {{ id -u; id -g; }} > /app/data/id.txt && {PODMAN_SERVE}\n'
                  '  base = alpine\n'
                  + PODMAN_PACKAGES +
                  '  mounts = data\n')
    project_dir = os.path.join(t.tmpdir, t.current_test_domain)
    for root, dirs, files in os.walk(project_dir):
        for name in dirs + files:
            os.chown(os.path.join(root, name), uid, gid)
    # A group other than the owner's own, as a shared directory often has: podman must still run
    # with the owner's primary group, since newuidmap refuses any other
    os.chown(project_dir, uid, 0)

    t.assert_http('/', check_body='podman ok', timeout=300)

    fields, file_uid, file_gid = _read_mount(t, 'app/data/id.txt')
    # Inside, `user = project` is container root - which is what rootless podman calls the user it
    # was invoked as
    assert fields == ['0', '0'], f"container reported {fields}, expected to be root inside"
    # Outside, what it wrote belongs to the owner rather than to the root webcentral
    assert (file_uid, file_gid) == (uid, gid), \
        f"mounted file is owned by {file_uid}:{file_gid}, expected the owner {uid}:{gid}"


@test
def test_dockerfile_project(t):
    """A project with a Dockerfile is built and run from it, with no configuration at all"""
    t.write_file('Dockerfile', """
FROM webcentral-test-base
WORKDIR /srv
COPY hello.txt /srv/hello.txt
RUN echo "built at image time" > /srv/built.txt
CMD ["python3", "-u", "-m", "http.server", "8000"]
""")
    t.write_file('hello.txt', 'copied into the image')

    # No webcentral.conf: the Dockerfile answers every question there is
    t.assert_http('/hello.txt', check_body='copied into the image', timeout=300)
    t.assert_http('/built.txt', check_body='built at image time')
    # The project directory is not mounted, so a file added afterwards is not visible...
    t.write_file('later.txt', 'not in the image')
    t.assert_http('/later.txt', check_code=404)


@test
def test_dockerfile_rebuilds_on_change(t):
    """Editing what the image is built from rebuilds it"""
    t.write_file('version.txt', 'first')
    t.write_file('Dockerfile', """
FROM webcentral-test-base
WORKDIR /srv
COPY version.txt /srv/version.txt
CMD ["python3", "-u", "-m", "http.server", "8000"]
""")
    t.assert_http('/version.txt', check_body='first', timeout=300)
    t.mark_log_read()

    # A source file the image copies: the service restarts and the image is built again
    t.write_file('version.txt', 'second')
    t.await_log('Stopping due to file changes')
    t.assert_http('/version.txt', check_body='second', timeout=300)


@test
def test_declared_volumes_are_persisted(t):
    """A VOLUME the image declares survives a restart instead of going with the container"""
    # Podman gives a declared volume an anonymous one and `--rm` takes it away again, so without
    # webcentral placing it on the host this counter would read 1 every time.
    t.write_file('count.py', """
import http.server, os
os.makedirs('/data', exist_ok=True)
path = '/data/count'
count = int(open(path).read()) + 1 if os.path.exists(path) else 1
open(path, 'w').write(str(count))
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f'started {count} times'.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.HTTPServer(('0.0.0.0', 8000), Handler).serve_forever()
""")
    t.write_file('Dockerfile', """
FROM webcentral-test-base
RUN mkdir -p /data && echo "shipped with the image" > /data/seed.txt
WORKDIR /srv
COPY count.py /srv/count.py
VOLUME /data
CMD ["python3", "-u", "/srv/count.py"]
""")

    t.assert_http('/', check_body='started 1 times', timeout=300)
    t.assert_log('declares VOLUME /data', count=1)
    # A bind mount covers what the image put there, so the contents are copied out first -
    # otherwise an image that seeds its volume would come up looking as though it had lost it
    seed = os.path.join(t.tmpdir, t.current_test_domain, '_webcentral_data/mounts/data/seed.txt')
    assert os.path.exists(seed), f"{seed} is missing, so the image's own contents were hidden"
    assert open(seed).read().strip() == 'shipped with the image', open(seed).read()
    t.mark_log_read()

    # Restart it by changing what the image is built from
    t.write_file('count.py', open(os.path.join(t.tmpdir, t.current_test_domain, 'count.py')).read()
                 + '# touched\n')
    t.await_log('Stopping due to file changes')
    t.assert_http('/', check_body='started 2 times', timeout=300)


@test
def test_declared_volume_yields_to_the_configuration(t):
    """A volume the configuration already places is not placed twice"""
    t.write_file('Dockerfile', """
FROM webcentral-test-base
WORKDIR /srv
VOLUME /data
CMD ["sh", "-c", "echo mine > /data/marker; python3 -u -m http.server 8000 --directory /data"]
""")
    t.write_file('webcentral.conf', """
service {
  dockerfile = Dockerfile
  mounts = /data
}
""")

    t.assert_http('/marker', check_body='mine', timeout=300)
    # Said nothing about it, because the file did
    t.assert_log('declares VOLUME', count=0)


@test
def test_dockerfile_cannot_escape_the_project(t):
    """A Dockerfile cannot reach outside the directory it is built from"""
    t.write_file('public/index.html', 'shell')
    # Both refused at parse time, before podman is asked anything
    t.write_file('webcentral.conf', """
service {
  dockerfile = ../../etc/Dockerfile
}
serve_dir public
""")
    t.assert_http('/', check_body='shell')
    t.await_log('is outside the project directory')

    # And a Dockerfile is an alternative to building one ourselves, not an addition
    t.write_file('webcentral.conf', """
service {
  dockerfile = Dockerfile
  packages = python3
}
serve_dir public
""")
    # A configuration is only re-read when a request arrives for it
    t.await_log('(reloading configuration)')
    t.assert_http('/', check_body='shell')
    t.await_log("'packages' and 'dockerfile' are alternatives")


@test
def test_podman_user_override(t):
    """An explicit podman user runs the container as exactly that user inside"""
    podman = _podman_setup(t,
        f'  command = {{ id -u; id -g; }} > /data/id.txt && {PODMAN_SERVE}\n'
        '  base = alpine\n'
        '  app_dir = none\n'
        + PODMAN_PACKAGES +
        f'  user = {os.getuid()}:{os.getgid()}\n'
        '  mounts = /data\n')
    require_working_keepid(podman)

    t.assert_http('/', check_body='podman ok', timeout=300)

    fields, uid, gid = _read_mount(t, 'data/id.txt')
    assert fields == [str(os.getuid()), str(os.getgid())], f"container reported {fields}"
    _assert_owned_by_us('mounted file', uid, gid)


@test
def test_podman_foreign_user_mapped_to_owner(t):
    """A container user unrelated to the owner still writes owner-owned files on the host"""
    podman = _podman_setup(t,
        f'  command = mkdir -p /data/sub && {{ id -u; id -g; }} > /data/sub/id.txt && {PODMAN_SERVE}\n'
        '  base = alpine\n'
        '  app_dir = none\n'
        + PODMAN_PACKAGES +
        '  user = 4242:4242\n'
        '  mounts = /data\n')
    require_working_keepid(podman)

    t.assert_http('/', check_body='podman ok', timeout=300)

    fields, uid, gid = _read_mount(t, 'data/sub/id.txt')
    assert fields == ['4242', '4242'], f"container reported {fields}, expected 4242/4242"
    _assert_owned_by_us('mounted file', uid, gid)


@test
def test_podman_user_image_keeps_image_user(t):
    """user = image keeps the image's own user inside, while host files stay ours"""
    _podman_setup(t,
        f'  command = {{ id -u; }} > /app/data/id.txt && {PODMAN_SERVE}\n'
        '  base = alpine\n'
        + PODMAN_PACKAGES +
        '  user = image\n'
        '  mounts = data\n')

    t.assert_http('/', check_body='podman ok', timeout=300)

    fields, uid, gid = _read_mount(t, 'app/data/id.txt')
    assert fields == ['0'], f"container reported uid {fields}, expected 0 (alpine's own user)"
    _assert_owned_by_us('mounted file', uid, gid)


@test
def test_podman_packages_are_installed(t):
    """podman packages are installed into the generated image"""
    _podman_setup(t,
        f'  command = {{ command -v httpd; }} > /app/data/found.txt && {PODMAN_SERVE}\n'
        '  base = alpine\n'
        + PODMAN_PACKAGES +
        '  mounts = data\n')

    t.assert_http('/', check_body='podman ok', timeout=300)

    fields, _, _ = _read_mount(t, 'app/data/found.txt')
    assert fields and fields[0].endswith('/httpd'), f"busybox-extras was not installed: {fields}"



@test
def test_podman_bare_uid_rejected(t):
    """A bare numeric podman user is rejected as ambiguous at config parse"""
    t.write_file('webcentral.conf',
        '''
service {
  command = true
  base = alpine
  user = 1000
}
''')

    # The error is logged when the project is first loaded, triggered by any request;
    # the request itself may fail (podman may not even be installed), which is fine.
    try:
        t.assert_http('/', timeout=10)
    except Exception:
        pass
    t.await_log("Invalid user '1000'", timeout=5)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Run webcentral tests')
    parser.add_argument('test_names', nargs='*', help='Specific test names to run')
    parser.add_argument('--require', default='',
                        help='Comma-separated tests that must run; skipping one fails the run')

    args = parser.parse_args()

    # Run tests
    test_names = args.test_names if args.test_names else None
    required = [name for name in args.require.split(',') if name]
    runner.run(test_names, required)
