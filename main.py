import tkinter as tk
import CONFIG as C

from Algorithms.AES_file import process_and_save
from Windows.attack_gui import ShorRSAApp
from Windows.decryption import Decryption
from Windows.encryption import Encryption
from Windows.send_recive import FileTransferGUI

extra_window = None


def create_window():
    global extra_window
    if extra_window is None or not extra_window.winfo_exists():
        extra_window = Encryption()
    else:
        extra_window.lift()


def create_window_one():
    global extra_window
    if extra_window is None or not extra_window.winfo_exists():
        extra_window = Decryption()
    else:
        extra_window.lift()


def create_window_recive():
    global extra_window
    if extra_window is None or not extra_window.winfo_exists():
        extra_window = FileTransferGUI()
    else:
        extra_window.lift()


def create_window_attack():
    global extra_window
    if extra_window is None or not extra_window.winfo_exists():
        extra_window = ShorRSAApp()
    else:
        extra_window.lift()


def close_window():
    window.destroy()



window = tk.Tk()
window.geometry(C.RESOLUTION)
window.title("Encryption Project")


window.configure(bg="#2c2f33")


frame = tk.Frame(window, bg="#2c2f33")
frame.pack(fill="both", expand=True, padx=40, pady=40)


def make_modern_button(parent, text, command):
    btn = tk.Label(
        parent,
        text=text,
        font=(C.SMA_FONT[0], C.SMA_FONT[1], "bold"),
        bg="#5865f2",
        fg="white",
        padx=15,
        pady=12,
        bd=0,
        relief="flat",
        cursor="hand2"
    )
    btn.pack(fill="x", pady=8, ipadx=5)


    def on_enter(e):
        btn.configure(bg="#4752c4")
    def on_leave(e):
        btn.configure(bg="#5865f2")

    btn.bind("<Enter>", on_enter)
    btn.bind("<Leave>", on_leave)
    btn.bind("<Button-1>", lambda e: command())

    return btn



buttons = [
    ("🔒 Encryption", create_window),
    ("🔑 Decryption", create_window_one),
    ("📤 Send/Receive Encrypted Data", create_window_recive),
    ("⚡ Shor Attack", create_window_attack),
    ("❌ Close", close_window),
]

for text, command in buttons:
    make_modern_button(frame, text, command)


window.mainloop()
