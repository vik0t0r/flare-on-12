import threading
import os
import sys
from frida_tools.application import Reactor
import frida
import sys
sys.stdout.reconfigure(encoding='utf-8')

class Application:
    def __init__(self, js_path="logFiles.js"):
        self._stop_requested = threading.Event()
        self._reactor = Reactor(run_until_return=lambda reactor: self._stop_requested.wait())

        self._device = frida.get_local_device()
        self._sessions = set()

        # track which pids we've already instrumented to avoid double-injection
        self._instrumented_pids = set()

        # load JS once
        self.js_path = os.path.abspath(js_path)
        if not os.path.exists(self.js_path):
            print(f"[!] JS file not found: {self.js_path}")
            sys.exit(1)

        with open(self.js_path, "r", encoding="utf-8") as f:
            self.js_source = f.read()

        # register device events
        self._device.on("child-added", lambda child: self._reactor.schedule(lambda: self._on_child_added(child)))
        self._device.on("child-removed", lambda child: self._reactor.schedule(lambda: self._on_child_removed(child)))
        self._device.on("output", lambda pid, fd, data: self._reactor.schedule(lambda: self._on_output(pid, fd, data)))

    def run(self):
        self._reactor.schedule(lambda: self._start())
        self._reactor.run()

    def _start(self):
        # NOTE: use proper escaping for backslashes on Windows  "UUUUUUUUUUUUUUUU"
                                                      
        argv = [r"c:\Users\flare\Desktop\ntfsm.exe", "UPiiiiiiiiiiiiii"]
        env = {
            "BADGER": "badger-badger-badger",
            "SNAKE": "mushroom-mushroom",
        }
        print(f"✔ spawn(argv={argv})")
        try:
            pid = self._device.spawn(argv, env=env, stdio="pipe")
        except Exception as e:
            print(f"[!] spawn failed: {e}")
            self._stop_requested.set()
            return

        # instrument the spawned root process
        self._instrument(pid)

    def _stop_if_idle(self):
        if len(self._sessions) == 0:
            self._stop_requested.set()

    def _instrument(self, pid):
        # Dedupe: if we've already instrumented this pid, skip
        if pid in self._instrumented_pids:
            print(f"[!] _instrument: pid {pid} already instrumented, skipping")
            return

        print(f" attach(pid={pid})")
        try:
            session = self._device.attach(pid)
        except Exception as e:
            print(f"[!] attach failed for pid={pid}: {e}")
            return

        # record session, handle detach
        session.on("detached", lambda reason: self._reactor.schedule(lambda: self._on_detached(pid, session, reason)))

        # try to enable child gating on the session if available
        try:
            print(" enable_child_gating()")
            session.enable_child_gating()
        except Exception as e:
            print(f"[!] enable_child_gating() failed for pid={pid}: {e}")

        # create and load the script from file
        try:
            print(" create_script()")
            script = session.create_script(self.js_source)
            # message handler: we expect parent JS to send createprocess messages
            script.on("message", lambda message, data: self._reactor.schedule(lambda: self._on_message(pid, message, data)))
            print(" load()")
            script.load()

            # mark instrumented before resume to avoid races
            self._instrumented_pids.add(pid)
            print(f"[+] Marked pid {pid} as instrumented")

            print(f" resume(pid={pid})")
            # resume the spawn so it begins execution under instrumentation
            try:
                self._device.resume(pid)
            except Exception as e:
                print(f"[!] device.resume({pid}) failed: {e}")

            self._sessions.add(session)
        except Exception as e:
            print(f"[!] create/load script failed for pid={pid}: {e}")
            try:
                session.detach()
            except Exception:
                pass
            # ensure we don't leave a stale entry if we added it prematurely
            if pid in self._instrumented_pids:
                self._instrumented_pids.discard(pid)

    def _on_child_added(self, child):
        print(f" child_added: {child}")
        # child has attributes like .pid; protect in case structure differs
        try:
            child_pid = getattr(child, "pid", None) or getattr(child, "identifier", None)
            if child_pid is None:
                print(f"[!] child-added event without pid: {child}")
                return

            # If already instrumented, skip
            if child_pid in self._instrumented_pids:
                print(f"[!] child_added: pid {child_pid} already instrumented, skipping")
                return

            # Instrument the child
            print(f"[+] child_added: instrumenting pid {child_pid}")
            self._instrument(child_pid)
        except Exception as e:
            print(f"[!] error handling child-added: {e}")

    def _on_child_removed(self, child):
        print(f" child_removed: {child}")

    def _on_output(self, pid, fd, data):
        print(f" output: pid={pid}, fd={fd}, data={repr(data)}")

    def _on_detached(self, pid, session, reason):
        print(f" detached: pid={pid}, reason='{reason}'")
        try:
            self._sessions.remove(session)
        except KeyError:
            pass
        self._reactor.schedule(self._stop_if_idle, delay=0.5)

    def _on_message(self, parent_pid, message, data=None):
        # message may be dicts like {'type':'send','payload':...} or other forms — print fully
        print(f"message from pid={parent_pid}: {message}")
        if data:
            print(f"  (with data, {len(data)} bytes)")

        # Try to parse createprocess messages sent from the parent's JS (send({...}))
        payload = None
        try:
            if isinstance(message, dict) and message.get("type") == "send":
                payload = message.get("payload")
            elif isinstance(message, dict) and message.get("type") is not None:
                # older style: the message might already be the payload
                payload = message
            else:
                # Could be other message; ignore
                payload = None
        except Exception:
            payload = None

        if not payload:
            return

        # handle createprocess payload
        try:
            if payload.get("type") == "createprocess":
                child_pid = int(payload.get("pid"))
                child_tid = payload.get("tid")
                cmd = payload.get("cmd")
                print(f"[+] parent reported createprocess -> pid={child_pid}, tid={child_tid}, cmd={cmd}")

                # If we already instrumented this pid (via child-added), skip
                if child_pid in self._instrumented_pids:
                    print(f"[!] createprocess handler: pid {child_pid} already instrumented, skipping")
                    return

                # Otherwise instrument it now
                print(f"[+] createprocess handler: instrumenting pid {child_pid}")
                self._instrument(child_pid)
        except Exception as e:
            print(f"[!] error handling message payload: {e}")

if __name__ == "__main__":
    # optionally accept a JS path from argv
    jsfile = "logFiles.js"
    if len(sys.argv) > 1:
        # first argument can be script path
        jsfile = sys.argv[1]
    app = Application(js_path=jsfile)
    app.run()
