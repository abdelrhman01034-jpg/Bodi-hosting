from pathlib import Path

p = Path("app.py")
s = p.read_text()

if "import uuid" not in s:
    s = s.replace("import re\n", "import re\nimport uuid\n", 1)

old = '''    f = request.files["file"]
    safe_name = secure_filename(f.filename or "")
    if not safe_name:
        return jsonify({"success": False, "error": "Invalid filename"}), 400
'''

new = '''    f = request.files["file"]
    original_name = f.filename or ""
    safe_name = secure_filename(original_name)

    if not safe_name:
        ext = Path(original_name).suffix.lower()
        allowed_ext = {
            ".zip", ".py", ".txt", ".json",
            ".html", ".js", ".css", ".png",
            ".jpg", ".jpeg", ".pdf"
        }
        if ext not in allowed_ext:
            return jsonify({
                "success": False,
                "error": "Unsupported filename extension"
            }), 400

        safe_name = f"upload_{uuid.uuid4().hex}{ext}"
'''

if old not in s:
    print("ERROR: Original code block not found. No changes made.")
else:
    p.write_text(s.replace(old, new, 1))
    print("Upload filename fix applied successfully.")
