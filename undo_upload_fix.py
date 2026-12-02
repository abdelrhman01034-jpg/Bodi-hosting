from pathlib import Path

p = Path("app.py")
s = p.read_text()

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

old = '''    f = request.files["file"]
    safe_name = secure_filename(f.filename or "")
    if not safe_name:
        return jsonify({"success": False, "error": "Invalid filename"}), 400
'''

if new not in s:
    print("لم يتم العثور على التعديل. لم يتغير الملف.")
else:
    s = s.replace(new, old, 1)
    s = s.replace("import uuid\n", "", 1)
    p.write_text(s)
    print("تم التراجع عن تعديل رفع الملفات.")
