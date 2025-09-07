import requests
import os
import hashlib
from urllib.parse import urlparse

def sanitize_filename(filename: str) -> str:
    """Ensure filename is safe and fallback to default if invalid."""
    if not filename or "." not in filename:
        return "downloaded_image.jpg"
    return filename

def hash_content(content: bytes) -> str:
    """Generate a hash of the content to detect duplicates."""
    return hashlib.sha256(content).hexdigest()

def fetch_image(url: str, save_dir="Fetched_Images", known_hashes=None):
    """Fetch and save a single image safely."""
    try:
        # Ensure directory exists
        os.makedirs(save_dir, exist_ok=True)

        # Security precautions: Only allow http/https, block suspicious file extensions
        parsed_url = urlparse(url)
        if parsed_url.scheme not in ("http", "https"):
            print(f"✗ Skipping {url} — Unsupported URL scheme")
            return
        ext = os.path.splitext(parsed_url.path)[1].lower()
        if ext in [".exe", ".bat", ".cmd", ".js", ".msi", ".sh"]:
            print(f"✗ Skipping {url} — Suspicious file extension: {ext}")
            return

        # Fetch with timeout and custom User-Agent header
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Accept": "image/*,*/*;q=0.8"
        }
        response = requests.get(url, timeout=10, stream=True, headers=headers)
        response.raise_for_status()

        # --- HTTP header checks ---
        content_type = response.headers.get("Content-Type", "")
        if not content_type.startswith("image/"):
            print(f"✗ Skipping {url} — Not an image (Content-Type: {content_type})")
            return

        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > 5 * 1024 * 1024:  # 5 MB limit
            print(f"✗ Skipping {url} — File too large ({int(content_length)/1024:.1f} KB)")
            return

        # Check for suspicious headers
        if "Content-Disposition" in response.headers:
            disp = response.headers["Content-Disposition"].lower()
            if "attachment" in disp and not disp.endswith(ext):
                print(f"✗ Skipping {url} — Suspicious Content-Disposition header")
                return

        # Read content safely
        content = response.content
        file_hash = hash_content(content)

        # Prevent duplicates
        if known_hashes is not None and file_hash in known_hashes:
            print(f"✗ Duplicate detected — {url} not saved")
            return
        if known_hashes is not None:
            known_hashes.add(file_hash)

        # Extract and sanitize filename
        filename = sanitize_filename(os.path.basename(parsed_url.path))
        filepath = os.path.join(save_dir, filename)

        # If file exists, avoid overwrite by renaming
        base, ext = os.path.splitext(filename)
        counter = 1
        while os.path.exists(filepath):
            filename = f"{base}_{counter}{ext}"
            filepath = os.path.join(save_dir, filename)
            counter += 1

        # Save file
        with open(filepath, "wb") as f:
            f.write(content)

        print(f"✓ Saved: {filename} (from {url})")
    except requests.exceptions.RequestException as e:
        print(f"✗ Connection error with {url}: {e}")
    except Exception as e:
        print(f"✗ Unexpected error with {url}: {e}")

def main():
    print("Welcome to the Ubuntu Image Fetcher")
    print("A mindful tool for collecting and sharing images\n")
    
    # Get multiple URLs
    urls = input("Enter image URLs separated by spaces:\n> ").split()
    
    # Track known hashes for duplicate prevention
    known_hashes = set()
    
    for url in urls:
        fetch_image(url, known_hashes=known_hashes)
    
    print("\nConnection strengthened. Community enriched.")
    print("A person is a person through other persons. — Ubuntu")

if __name__ == "__main__":
    main()
