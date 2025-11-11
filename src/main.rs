use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use std::sync::Arc;
use tokio::sync::Notify;

// RustCrypto AES (compatible versions)
use aes::Aes256;
use block_modes::{BlockMode, Cbc};
use block_modes::block_padding::Pkcs7;
use hex::{encode, decode};

type Aes256Cbc = Cbc<Aes256, Pkcs7>;

// Fixed key and IV for simplicity (32-byte key, 16-byte IV)
// NOTE: fixed key/iv are insecure for real apps — use proper key management & random IVs
const KEY: &[u8; 32] = b"an_example_very_secure_key_1234!";
const IV: &[u8; 16] = b"unique_iv_123456";

// Encrypt plaintext -> hex string
fn encrypt_message(msg: &str) -> String {
    let cipher = Aes256Cbc::new_from_slices(KEY, IV).unwrap();
    let ciphertext = cipher.encrypt_vec(msg.as_bytes());
    encode(ciphertext)
}

// Decrypt hex string -> plaintext
fn decrypt_message(hex_msg: &str) -> String {
    let cipher = Aes256Cbc::new_from_slices(KEY, IV).unwrap();
    let ciphertext = decode(hex_msg).unwrap();
    let decrypted = cipher.decrypt_vec(&ciphertext).unwrap();
    String::from_utf8(decrypted).unwrap()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Notification for graceful shutdown
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify_clone = shutdown_notify.clone();

    // Bind TCP listener
    let listener = TcpListener::bind("127.0.0.1:8081").await?;
    println!("Encrypted chat server (admin) running on 127.0.0.1:8081");
    println!("Type `q` and press Enter in this console to stop the server.");

    // Broadcast channel holds encrypted (hex) messages
    let (tx, _rx): (broadcast::Sender<String>, broadcast::Receiver<String>) = broadcast::channel(100);

    // Admin subscriber: prints encrypted messages to server console
    {
        let mut admin_rx = tx.subscribe();
        let shutdown_notify = shutdown_notify.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = admin_rx.recv() => {
                        match res {
                            Ok(enc_msg) => {
                                println!("[ENCRYPTED] {}", enc_msg);
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                println!("[ADMIN] missed {} messages", n);
                            }
                        }
                    }
                    _ = shutdown_notify.notified() => {
                        // Shutdown requested
                        break;
                    }
                }
            }
            println!("Admin listener stopped.");
        });
    }

    // Admin input task: read stdin and handle commands (e.g., quit)
    {
        let shutdown_notify = shutdown_notify_clone.clone();
        tokio::spawn(async move {
            let stdin = tokio::io::stdin();
            let mut reader = BufReader::new(stdin).lines();

            while let Ok(Some(line)) = reader.next_line().await {
                let cmd = line.trim();
                if cmd.eq_ignore_ascii_case("q") {
                    println!("Shutdown requested by admin.");
                    shutdown_notify.notify_waiters();
                    break;
                } else if cmd.is_empty() {
                    continue;
                } else {
                    println!("Unknown admin command: {}", cmd);
                    println!("Available commands: q");
                }
            }
        });
    }

    // Main accept loop
    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let (socket, addr) = accept_res?;
                println!("Connection detected: {}", addr);

                let tx = tx.clone();
                let mut rx = tx.subscribe();

                tokio::spawn(async move {
                    let (reader, mut writer) = socket.into_split();
                    let mut reader = BufReader::new(reader);
                    let mut line = String::new();

                    // Task: forward broadcasted encrypted messages to this client (decrypt before writing)
                    let write_task = tokio::spawn(async move {
                        while let Ok(enc_msg) = rx.recv().await {
                            // decrypt before sending to client
                            let decrypted_msg = decrypt_message(&enc_msg);
                            if writer.write_all(decrypted_msg.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    });

                    // Read from client, encrypt, broadcast
                    loop {
                        line.clear();
                        let bytes_read = match reader.read_line(&mut line).await {
                            Ok(n) => n,
                            Err(_) => 0,
                        };
                        if bytes_read == 0 {
                            break; // client disconnected
                        }

                        // Format plaintext message and encrypt
                        let plaintext = format!("{}: {}", addr, line);
                        let encrypted_msg = encrypt_message(&plaintext);

                        // Broadcast encrypted hex string
                        let _ = tx.send(encrypted_msg);
                    }

                    write_task.abort();
                    println!("Client {} disconnected", addr);
                });
            }

            // Shutdown triggered by admin command
            _ = shutdown_notify.notified() => {
                println!("Server shutdown sequence starting...");
                break;
            }
        }
    }

    println!("Server shutting down.");
    Ok(())
}
