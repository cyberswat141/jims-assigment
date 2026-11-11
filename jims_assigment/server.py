import socket
import threading

host = "127.0.0.1"
port = 4444

def listen_for_connection():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((host, port))
    s.listen()
    conn, addr = s.accept()
    return conn, addr

def sending_data(conn, addr):

    with conn:
        print(f"client connection{addr}")
        print("To quit the connection type 'quit' ")
        while True:
            msg = input("> ")

            if msg == "quit" or msg == "Quit":
                break
            if not msg:
                continue

            conn.sendall(msg.encode())


def recv_data(conn):
        while True:
            data = conn.recv(1024)

            if not data:
                print("connection closed")
                break

            print(f"\r\033 [aquired: {data.decode()}\n> ", end="", flush=True)


def main():
        conn, addr = listen_for_connection()
        t1 = threading.Thread(target=recv_data, args=(conn,))
        t1.start()
        t2 = threading.Thread(target=sending_data, args=(conn, addr))
        t2.start()

        t1.join()
        t2.join()

main()