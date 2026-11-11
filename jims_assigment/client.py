import socket
import threading

host = "127.0.0.1"
port = 4444

def connect():
          s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
          s.connect((host,port))
          print("user has connected to server to quit type 'quit' ")
          return s

def  send_data(s):
     while True:
        msg = input("> ")

        if msg == "quit" or msg == "Quit":
            break
        if not msg:
            continue

        s.sendall(msg.encode())

def recv_data(s):
    while True:
        data = s.recv(1024)

        if not data:
            print("connection closed")
            break
        
        print(f"\r\033 [aquired: {data.decode()}\n> ", end="", flush=True)

def main():
        with connect() as s:
            t1 = threading.Thread(target=recv_data, args=(s,))
            t1.start()
            t2 = threading.Thread(target=send_data, args=(s,))
            t2.start()

            t1.join()
            t2.join()

main()