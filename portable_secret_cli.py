#!/usr/bin/env python3
"""
Portable Secret CLI - Create encrypted HTML files that can be decrypted in any browser

Inspired by https://mprimi.github.io/portable-secret/
"""

import argparse
import sys
import getpass
import os
import base64
import json
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import secrets


def encrypt_secret(secret_data: bytes, password: str) -> dict:
    """
    Encrypt the secret using AES-GCM with PBKDF2 key derivation
    Returns a dictionary with encrypted data and metadata
    """
    # Generate random salt and IV
    salt = secrets.token_bytes(32)  # 256-bit salt
    iv = secrets.token_bytes(12)    # 96-bit IV for GCM
    
    # Derive key using PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key
        salt=salt,
        iterations=100000,  # OWASP recommended minimum
        backend=default_backend()
    )
    key = kdf.derive(password.encode('utf-8'))
    
    # Encrypt using AES-GCM
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, secret_data, None)
    
    return {
        'salt': base64.b64encode(salt).decode('ascii'),
        'iv': base64.b64encode(iv).decode('ascii'),
        'ciphertext': base64.b64encode(ciphertext).decode('ascii'),
        'iterations': 100000
    }

def get_default_template() -> str:
    """
    Returns the default HTML template with placeholders
    """
    return '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Custom Secret Vault</title>
    <style>
        body {
            font-family: 'Courier New', monospace;
            background: #0d1117;
            color: #c9d1d9;
            margin: 0;
            padding: 20px;
            min-height: 100vh;
        }
        .container {
            max-width: 600px;
            margin: 0 auto;
            background: #161b22;
            border-radius: 6px;
            border: 1px solid #30363d;
            padding: 32px;
            box-shadow: 0 16px 32px rgba(1,4,9,0.85);
        }
        .header {
            text-align: center;
            margin-bottom: 32px;
        }
        .logo {
            font-size: 3em;
            color: #f85149;
            margin-bottom: 16px;
        }
        h1 {
            color: #f0f6fc;
            margin: 0 0 8px 0;
            font-size: 24px;
        }
        .subtitle {
            color: #8b949e;
            font-size: 14px;
        }
        .form-group {
            margin-bottom: 24px;
        }
        label {
            display: block;
            margin-bottom: 8px;
            color: #f0f6fc;
            font-weight: 600;
        }
        input[type="password"] {
            width: 100%;
            padding: 12px;
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            color: #c9d1d9;
            font-family: inherit;
            box-sizing: border-box;
        }
        input[type="password"]:focus {
            outline: none;
            border-color: #f85149;
            box-shadow: 0 0 0 3px rgba(248,81,73,0.3);
        }
        .btn {
            background: linear-gradient(180deg, #f85149 0%, #da3633 100%);
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 6px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 600;
            width: 100%;
            margin-top: 16px;
            font-family: inherit;
        }
        .btn:hover {
            background: linear-gradient(180deg, #da3633 0%, #c93026 100%);
        }
        .btn:disabled {
            background: #484f58;
            cursor: not-allowed;
        }
        .result {
            margin-top: 32px;
            padding: 24px;
            background: #0d1117;
            border-radius: 6px;
            border: 1px solid #238636;
            display: none;
        }
        .error {
            margin-top: 24px;
            padding: 16px;
            background: #0d1117;
            border: 1px solid #f85149;
            border-radius: 6px;
            color: #ffa198;
            display: none;
        }
        .secret-content {
            background: #0d1117;
            padding: 16px;
            border-radius: 6px;
            border: 1px solid #30363d;
            margin-top: 16px;
            white-space: pre-wrap;
            word-wrap: break-word;
            font-family: 'Courier New', monospace;
            max-height: 400px;
            overflow-y: auto;
            color: #c9d1d9;
        }
        .markdown-content {
            background: #0d1117;
            padding: 20px;
            border-radius: 6px;
            border: 1px solid #30363d;
            margin-top: 16px;
            max-height: 600px;
            overflow-y: auto;
            line-height: 1.6;
            color: #c9d1d9;
        }
        .markdown-content h1, .markdown-content h2, .markdown-content h3,
        .markdown-content h4, .markdown-content h5, .markdown-content h6 {
            color: #f0f6fc;
            margin-top: 1.5em;
            margin-bottom: 0.5em;
        }
        .markdown-content h1 { border-bottom: 1px solid #21262d; padding-bottom: 0.5em; }
        .markdown-content h2 { border-bottom: 1px solid #21262d; padding-bottom: 0.3em; }
        .markdown-content code {
            background: #161b22;
            padding: 2px 4px;
            border-radius: 3px;
            color: #e6edf3;
            font-family: 'Courier New', monospace;
        }
        .markdown-content pre {
            background: #161b22;
            padding: 16px;
            border-radius: 6px;
            overflow-x: auto;
            border: 1px solid #30363d;
        }
        .markdown-content pre code {
            background: none;
            padding: 0;
        }
        .markdown-content blockquote {
            border-left: 4px solid #30363d;
            padding-left: 16px;
            margin-left: 0;
            color: #8b949e;
        }
        .markdown-content table {
            border-collapse: collapse;
            width: 100%;
            margin: 1em 0;
        }
        .markdown-content th, .markdown-content td {
            border: 1px solid #30363d;
            padding: 8px 12px;
            text-align: left;
        }
        .markdown-content th {
            background: #161b22;
            font-weight: 600;
        }
        .markdown-content a {
            color: #58a6ff;
            text-decoration: none;
        }
        .markdown-content a:hover {
            text-decoration: underline;
        }
        .download-btn {
            background: linear-gradient(180deg, #238636 0%, #196127 100%);
            margin-top: 16px;
            display: none;
        }
        .download-btn:hover {
            background: linear-gradient(180deg, #196127 0%, #14501e 100%);
        }
        .toggle-view {
            background: linear-gradient(180deg, #8957e5 0%, #6f42c1 100%);
            display: none;
        }
        .toggle-view:hover {
            background: linear-gradient(180deg, #6f42c1 0%, #5a2d91 100%);
        }
        .view-toggle-container {
            margin-top: 16px;
            display: flex;
            justify-content: center;
            gap: 16px;
            flex-wrap: wrap;
        }
        .info {
            margin-top: 32px;
            padding: 16px;
            background: #0d1117;
            border: 1px solid #1f6feb;
            border-radius: 6px;
            color: #79c0ff;
            font-size: 12px;
        }
        .terminal-prompt {
            color: #7c3aed;
            margin-right: 8px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo">🔒</div>
            <h1><span class="terminal-prompt">$</span>Secure Vault</h1>
            <div class="subtitle">Enter decryption key to access classified data</div>
        </div>

        <form id="decryptForm">
            <div class="form-group">
                <label for="password"><span class="terminal-prompt">></span> Password:</label>
                <input type="password" id="password" name="password" placeholder="Enter decryption key..." required>
            </div>
            <button type="submit" class="btn" id="decryptBtn">Execute Decryption</button>
        </form>

        <div id="error" class="error"></div>

        <div id="result" class="result">
            <h3>✅ Access Granted - Data Decrypted</h3>
            <div id="secretContent" class="secret-content"></div>
            <div id="markdownContent" class="markdown-content" style="display: none;"></div>
            <div class="view-toggle-container">
                <button id="downloadBtn" class="btn download-btn">Download Decrypted Data</button>
                <button id="toggleViewBtn" class="btn toggle-view">Switch View Mode</button>
            </div>
        </div>

        <div class="info">
            <strong>🔐 SECURITY NOTICE:</strong> This vault contains encrypted classified data.
            All decryption operations are performed locally in your browser using military-grade encryption.
            No data is transmitted over any network. This file can be safely stored in insecure locations.
        </div>
    </div>

    <!-- Marked.js for markdown parsing -->
    <script src="https://cdn.jsdelivr.net/npm/marked@9.1.2/marked.min.js"></script>
    <script>
        {{DECRYPTION_SCRIPT}}
    </script>
</body>
</html>'''

def get_decryption_script(encrypted_data: dict) -> str:
    """
    Returns the JavaScript decryption code with embedded encrypted data
    """
    return '''// Encrypted data embedded in the HTML
        const ENCRYPTED_DATA = ''' + json.dumps(encrypted_data) + ''';

        async function deriveKey(password, salt, iterations) {
            const encoder = new TextEncoder();
            const passwordBuffer = encoder.encode(password);
            
            // Import password as key material
            const keyMaterial = await crypto.subtle.importKey(
                'raw',
                passwordBuffer,
                'PBKDF2',
                false,
                ['deriveKey']
            );
            
            // Derive AES key using PBKDF2
            return await crypto.subtle.deriveKey(
                {
                    name: 'PBKDF2',
                    salt: salt,
                    iterations: iterations,
                    hash: 'SHA-256'
                },
                keyMaterial,
                {
                    name: 'AES-GCM',
                    length: 256
                },
                false,
                ['decrypt']
            );
        }

        async function decryptSecret(password) {
            try {
                // Decode base64 data
                const salt = Uint8Array.from(atob(ENCRYPTED_DATA.salt), c => c.charCodeAt(0));
                const iv = Uint8Array.from(atob(ENCRYPTED_DATA.iv), c => c.charCodeAt(0));
                const ciphertext = Uint8Array.from(atob(ENCRYPTED_DATA.ciphertext), c => c.charCodeAt(0));
                
                // Derive key
                const key = await deriveKey(password, salt, ENCRYPTED_DATA.iterations);
                
                // Decrypt
                const decryptedBuffer = await crypto.subtle.decrypt(
                    {
                        name: 'AES-GCM',
                        iv: iv
                    },
                    key,
                    ciphertext
                );
                
                // Convert to string
                const decoder = new TextDecoder();
                return decoder.decode(decryptedBuffer);
            } catch (error) {
                throw new Error('Decryption failed. Please check your password.');
            }
        }

        document.getElementById('decryptForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            
            const password = document.getElementById('password').value;
            const decryptBtn = document.getElementById('decryptBtn');
            const errorDiv = document.getElementById('error');
            const resultDiv = document.getElementById('result');
            
            if (!password) {
                showError('Please enter a password');
                return;
            }
            
            // Show loading state
            decryptBtn.disabled = true;
            decryptBtn.textContent = 'Decrypting...';
            errorDiv.style.display = 'none';
            resultDiv.style.display = 'none';
            
            try {
                const decryptedSecret = await decryptSecret(password);
                showResult(decryptedSecret);
                
                // Clear password field for security
                document.getElementById('password').value = '';
            } catch (error) {
                showError(error.message);
            } finally {
                decryptBtn.disabled = false;
                decryptBtn.textContent = 'Decrypt Secret';
            }
        });

        function showError(message) {
            const errorDiv = document.getElementById('error');
            errorDiv.textContent = message;
            errorDiv.style.display = 'block';
        }

        function isMarkdown(content) {
            // Check for common markdown patterns
            const markdownPatterns = [
                /^#{1,6}\\s+.+$/m,           // Headers
                /^\\s*\\*.+$/m,              // Unordered lists
                /^\\s*\\d+\\.\\s+.+$/m,        // Ordered lists
                /\\[.+\\]\\(.+\\)/,            // Links
                /\\*\\*.+\\*\\*/,              // Bold
                /\\*.+\\*/,                  // Italic
                /``.+``/,                  // Code blocks
                /^\\s*>.+$/m,               // Blockquotes
                /^\\s*\\|.+\\|/m,             // Tables
                /^```[\\s\\S]*?```/m,        // Fenced code blocks
                /^---+$/m,                 // Horizontal rules
            ];
            
            let matches = 0;
            for (const pattern of markdownPatterns) {
                if (pattern.test(content)) {
                    matches++;
                }
            }
            
            // Consider it markdown if it has 2+ markdown patterns or starts with # header
            return matches >= 2 || /^#/.test(content.trim());
        }

        function showResult(secret) {
            const resultDiv = document.getElementById('result');
            const secretContent = document.getElementById('secretContent');
            const markdownContent = document.getElementById('markdownContent');
            const downloadBtn = document.getElementById('downloadBtn');
            const toggleViewBtn = document.getElementById('toggleViewBtn');
            const decryptForm = document.getElementById('decryptForm');
            
            secretContent.textContent = secret;
            resultDiv.style.display = 'block';
            
            // Hide the password form after successful decryption
            decryptForm.style.display = 'none';
            
            // Check if content appears to be markdown
            const isMarkdownContent = isMarkdown(secret);
            
            if (isMarkdownContent && typeof marked !== 'undefined') {
                // Configure marked options
                marked.setOptions({
                    breaks: true,
                    gfm: true,
                    headerIds: false,
                    sanitize: false
                });
                
                // Render markdown
                try {
                    markdownContent.innerHTML = marked.parse(secret);
                    toggleViewBtn.style.display = 'inline-block';
                    
                    let showingMarkdown = false;
                    toggleViewBtn.onclick = function() {
                        if (showingMarkdown) {
                            secretContent.style.display = 'block';
                            markdownContent.style.display = 'none';
                            toggleViewBtn.textContent = 'Show Rendered View';
                            showingMarkdown = false;
                        } else {
                            secretContent.style.display = 'none';
                            markdownContent.style.display = 'block';
                            toggleViewBtn.textContent = 'Show Raw Text';
                            showingMarkdown = true;
                        }
                    };
                    
                    // Auto-show rendered view for markdown
                    toggleViewBtn.click();
                } catch (error) {
                    console.error('Markdown parsing error:', error);
                    toggleViewBtn.style.display = 'none';
                }
            } else {
                toggleViewBtn.style.display = 'none';
            }
            
            // Show download button if content looks like it might be a file
            if (secret.length > 100 || secret.includes('\\n')) {
                downloadBtn.style.display = 'inline-block';
                downloadBtn.onclick = function() {
                    downloadDecryptedContent(secret);
                };
            }
        }

        function downloadDecryptedContent(content) {
            const blob = new Blob([content], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            
            // Use .md extension if content appears to be markdown
            const filename = isMarkdown(content) ? 'decrypted_secret.md' : 'decrypted_secret.txt';
            a.download = filename;
            
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }

        // Focus password field on load
        window.addEventListener('load', function() {
            document.getElementById('password').focus();
        });'''


def generate_html(encrypted_data: dict, filename: str, template_file: str = None) -> str:
    """
    Generate the self-contained HTML file with embedded decryption code
    """
    if template_file:
        try:
            with open(template_file, 'r', encoding='utf-8') as f:
                html_template = f.read()
        except FileNotFoundError:
            print(f"❌ Template file not found: {template_file}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"❌ Error reading template file: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        html_template = get_default_template()
    
    # Generate the decryption script with embedded data
    decryption_script = get_decryption_script(encrypted_data)
    
    # Replace placeholders in template
    html_content = html_template.replace('{{DECRYPTION_SCRIPT}}', decryption_script)
    
    return html_content


def main():
    parser = argparse.ArgumentParser(
        description='Create encrypted HTML files that can be decrypted in any browser',
        epilog='Example: echo "my secret" | python3 portable_secret_cli.py -o secret.html'
    )
    parser.add_argument('-o', '--output', 
                       help='Output HTML file (default: portable_secret.html)', 
                       default='portable_secret.html')
    parser.add_argument('-p', '--password',
                       help='Password for encryption (will prompt if not provided)')
    parser.add_argument('--stdin',
                       action='store_true',
                       help='Read secret from stdin (default behavior)')
    parser.add_argument('-t', '--template',
                       help='Custom HTML template file (uses default if not specified)')
    
    args = parser.parse_args()
    
    try:
        # Read secret from stdin
        if sys.stdin.isatty() and not args.stdin:
            print("Error: No input provided. Please pipe data to stdin or use --stdin flag.", file=sys.stderr)
            print("Example: echo 'my secret' | python3 portable_secret_cli.py", file=sys.stderr)
            sys.exit(1)
        
        secret_data = sys.stdin.buffer.read()
        if not secret_data:
            print("Error: No data received from stdin", file=sys.stderr)
            sys.exit(1)
        
        # Get password
        if args.password:
            password = args.password
        else:
            password = getpass.getpass("Enter password for encryption: ")
            if not password:
                print("Error: Password cannot be empty", file=sys.stderr)
                sys.exit(1)
        
        print(f"Encrypting {len(secret_data)} bytes of data...", file=sys.stderr)
        
        # Encrypt the secret
        encrypted_data = encrypt_secret(secret_data, password)
        
        # Generate HTML
        html_content = generate_html(encrypted_data, args.output, args.template)
        
        # Write to file
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"✅ Encrypted secret saved to: {args.output}", file=sys.stderr)
        print(f"📁 File size: {os.path.getsize(args.output)} bytes", file=sys.stderr)
        print(f"🌐 Open {args.output} in any browser to decrypt", file=sys.stderr)
        
    except KeyboardInterrupt:
        print("\n❌ Operation cancelled", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
