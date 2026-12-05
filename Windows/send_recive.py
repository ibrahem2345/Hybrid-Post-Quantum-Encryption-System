import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import socket
import os
import threading
import zipfile
from datetime import datetime

from Windows.key_files import KEY_TYPES, KeysExistError, generate_key_pair
from CONFIG import *
from Windows.transfer_utils import send_archive, receive_and_extract


class FileTransferGUI(tk.Toplevel):
    def __init__(self):
        super().__init__()

        self.title("Transfer Files")
        self.geometry("1920x1080")

        # Configure style
        style = ttk.Style()
        style.configure('TButton', padding=5)
        style.configure('TLabel', padding=5)
        style.configure('TEntry', padding=5)

        # Main container
        main_frame = ttk.Frame(self, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # File Selection Frame
        file_frame = ttk.LabelFrame(main_frame, text="File Selection", padding="10")
        file_frame.pack(fill=tk.X, padx=5, pady=5)

        self.files_to_send = []
        ttk.Button(file_frame, text="Add Files", command=self.add_files).pack(side=tk.LEFT, padx=5)
        ttk.Button(file_frame, text="Clear Files", command=self.clear_files).pack(side=tk.LEFT, padx=5)
        ttk.Button(file_frame, text="Generate Keys", command=self.generate_keys).pack(side=tk.RIGHT, padx=5)

        # Selected Files Frame
        files_frame = ttk.LabelFrame(main_frame, text="Selected Files", padding="10")
        files_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Add scrollbar to files list
        files_scroll = ttk.Scrollbar(files_frame)
        files_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.files_list = tk.Listbox(files_frame, yscrollcommand=files_scroll.set)
        self.files_list.pack(fill=tk.BOTH, expand=True)
        files_scroll.config(command=self.files_list.yview)

        # Network Settings Frame
        network_frame = ttk.LabelFrame(main_frame, text="Network Settings", padding="10")
        network_frame.pack(fill=tk.X, padx=5, pady=5)

        # Host settings
        host_frame = ttk.Frame(network_frame)
        host_frame.pack(fill=tk.X)
        ttk.Label(host_frame, text="Host:").pack(side=tk.LEFT)
        self.host_var = tk.StringVar(value=DEFAULT_HOST)
        ttk.Entry(host_frame, textvariable=self.host_var, width=15).pack(side=tk.LEFT, padx=5)

        # Port settings
        ttk.Label(host_frame, text="Port:").pack(side=tk.LEFT, padx=5)
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        ttk.Entry(host_frame, textvariable=self.port_var, width=6).pack(side=tk.LEFT)

        # Action Buttons Frame
        action_frame = ttk.Frame(main_frame)
        action_frame.pack(fill=tk.X, padx=5, pady=10)

        ttk.Button(action_frame, text="Send Files", command=self.threaded_send).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_frame, text="Start Server", command=self.start_server).pack(side=tk.LEFT, padx=5)

        # Progress Frame
        progress_frame = ttk.LabelFrame(main_frame, text="Progress", padding="10")
        progress_frame.pack(fill=tk.X, padx=5, pady=5)

        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill=tk.X)

        # Log Frame
        log_frame = ttk.LabelFrame(main_frame, text="Log", padding="10")
        log_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Add scrollbar to log
        scrollbar = ttk.Scrollbar(log_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.log_text = tk.Text(log_frame, height=10, yscrollcommand=scrollbar.set, state='disabled')
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Configure tag for log messages
        self.log_text.tag_configure('log', foreground='black')
        scrollbar.config(command=self.log_text.yview)

        # Server status
        self.server_running = False
        self.server_thread = None

    def log(self, message):
        # Enable text widget temporarily
        self.log_text.config(state='normal')
        # Insert message with tag
        self.log_text.insert(tk.END, f"{message}\n", 'log')
        self.log_text.see(tk.END)
        # Disable text widget again to prevent editing
        self.log_text.config(state='disabled')
        self.update_idletasks()

    def show_progress(self, done, total):
        progress = (done / total) * 100
        self.progress_var.set(progress)
        self.log(f"Progress: {progress:.2f}%")
        self.update_idletasks()

    #to run sending on a thread
    def threaded_send(self):
        threading.Thread(target=self.send_files, daemon=True).start()

    def add_files(self):
        filenames = filedialog.askopenfilenames(parent=self,initialdir=os.getcwd())
        if filenames:
            self.files_to_send.extend(filenames)
            self.update_files_list()
            self.log(f"Added {len(filenames)} file(s)")

    def clear_files(self):
        self.files_to_send.clear()
        self.update_files_list()
        self.log("Cleared file list")

    def ask_key_type(self):
        """Small modal dialog; returns "rsa", "mlkem", "hybrid" or None."""
        dialog = tk.Toplevel(self)
        dialog.title("Select Key Type")
        dialog.transient(self)
        choice = {"kind": None}

        def pick(kind):
            choice["kind"] = kind
            dialog.destroy()

        ttk.Label(dialog, text="Which key pair should be generated?").pack(padx=20, pady=10)
        for kind, (_, _, _, label) in KEY_TYPES.items():
            ttk.Button(dialog, text=label, command=lambda k=kind: pick(k)).pack(fill=tk.X, padx=20, pady=3)
        ttk.Button(dialog, text="Cancel", command=dialog.destroy).pack(pady=10)
        dialog.grab_set()
        self.wait_window(dialog)
        return choice["kind"]

    def generate_keys(self):
        kind = self.ask_key_type()
        if kind is None:
            return
        try:
            private_path, public_path = generate_key_pair(kind)
        except KeysExistError as e:
            messagebox.showwarning("Keys Exist", str(e), parent=self)
            return
        messagebox.showinfo("Keys Generated",
                            f"{KEY_TYPES[kind][3]} keys generated:\n{public_path} (share this one)\n"
                            f"{private_path} (keep this one secret)", parent=self)

    def update_files_list(self,):
        self.files_list.delete(0, tk.END)
        for file in self.files_to_send:
            self.files_list.insert(tk.END, os.path.basename(file))

    def create_zip(self, files):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        zip_path = os.path.join(os.path.dirname(files[0]), f"transfer_{timestamp}.zip")

        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for file in files:
                zipf.write(file, os.path.basename(file))

        return zip_path

    def send_files(self):
        if not self.files_to_send:
            messagebox.showerror("Error", "Please add files first!",parent=self)
            return

        try:
            # Create zip file
            self.log("Creating zip file...")
            zip_path = self.create_zip(self.files_to_send)
            self.log(f"Created zip file: {os.path.basename(zip_path)}")

            # Send file
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((self.host_var.get(), int(self.port_var.get())))

                # Send metadata and file data
                send_archive(s, zip_path, on_progress=self.show_progress)

                self.log(f"Files sent successfully!")

            # Clean up zip file
            os.remove(zip_path)

        except Exception as e:
            self.log(f"Error sending files: {str(e)}")
            messagebox.showerror("Error", f"Failed to send files: {str(e)}",parent=self)

    def receive_files(self):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('', int(self.port_var.get())))
                s.listen()
                self.log(f"Server listening on port {self.port_var.get()}...")

                while self.server_running:
                    conn, addr = s.accept()
                    self.log(f"Connection from {addr}")

                    try:
                        # Receive the zip file (validated header, streamed to disk),
                        # extract it into its own folder and remove the zip file
                        receive_and_extract(conn, SAVE_DIR, on_progress=self.show_progress)

                        self.log(f"\nFiles received successfully!")
                        self.log(f"Files extracted to: {SAVE_DIR}")

                        # Show popup with file location
                        messagebox.showinfo("Files Received",
                                            f"Files have been extracted to:\n\n{SAVE_DIR}",parent=self)

                    except Exception as e:
                        self.log(f"Error receiving files: {str(e)}")
                    finally:
                        conn.close()

        except Exception as e:
            self.log(f"Server error: {str(e)}")
        finally:
            self.server_running = False

    def start_server(self):
        if not self.server_running:
            self.server_running = True
            self.server_thread = threading.Thread(target=self.receive_files)
            self.server_thread.daemon = True
            self.server_thread.start()
            self.log("Server started")
        else:
            messagebox.showinfo("Info", "Server is already running",parent=self)

