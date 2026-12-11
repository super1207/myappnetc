import socket

try:
    s = socket.create_connection(("93.184.216.34", 8443), timeout=8)
    s.sendall(b"hello-e2e")
    s.settimeout(8)
    data = s.recv(1024)
    print("CLIENT-GOT:", data)
    s.close()
except Exception as e:
    print("CLIENT-ERR:", repr(e))
    raise SystemExit(1)
