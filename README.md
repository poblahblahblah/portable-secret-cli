# Portable Secret CLI

A command-line tool inspired by [Portable Secret](https://mprimi.github.io/portable-secret/) that creates encrypted, self-contained HTML files. These files can be decrypted in any modern web browser without requiring special software or internet connectivity.

## Features

- **Strong Encryption**: Uses AES-GCM with PBKDF2 key derivation (100,000 iterations)
- **Browser Compatible**: Works in any modern browser with Web Crypto API support
- **No Dependencies**: Generated HTML files are completely self-contained
- **Secure**: No data transmitted over the internet - decryption happens locally
- **Cross-Platform**: Works on any system with Python 3.6+
- **Markdown Rendering**: Automatically detects and renders markdown files with beautiful formatting
- **Toggle Views**: Switch between rendered markdown and raw text views

## Installation

1. Clone or download this repository
2. Install dependencies:
   ```bash
   pip3 install -r requirements.txt
   ```

## Usage

### Basic Usage
```bash
# Encrypt a message
echo "My secret message" | python3 portable_secret_cli.py -o secret.html

# Encrypt a file
cat confidential.txt | python3 portable_secret_cli.py -o encrypted_file.html

# Specify password via command line (less secure)
echo "Secret data" | python3 portable_secret_cli.py -p "mypassword" -o secret.html
```

## Custom Templates

You can customize the appearance and functionality of the generated HTML files using custom templates.

The repository includes `example_template.html` showing a dark-themed, terminal-style interface.

### Template Format

Custom templates should be HTML files with a special placeholder:
- `{{DECRYPTION_SCRIPT}}` - Where the JavaScript decryption code will be inserted

## Inspired By

This tool is inspired by [Portable Secret](https://mprimi.github.io/portable-secret/) by [Marco Primi](https://github.com/mprimi). The original concept of embedding encrypted data in self-contained HTML files is brilliant for creating truly portable encrypted secrets.

## License

MIT License

## Contributing

Closed for contributions. Feel free to fork and maintain your own, though!
