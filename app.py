from flask import Flask, render_template, request, send_file, make_response
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import os, hashlib, tempfile, time

app = Flask(__name__)

def derive_key(password):
    return hashlib.sha256(password.encode()).digest()

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        action = request.form["action"]
        password = request.form["password"]
        file = request.files["file"]

        key = derive_key(password)
        aesgcm = AESGCM(key)
        data = file.read()

        try:
            if action == "encrypt":
                nonce = os.urandom(12)
                output = nonce + aesgcm.encrypt(nonce, data, None)
                filename = file.filename + ".enc"
            else:
                nonce = data[:12]
                ciphertext = data[12:]
                output = aesgcm.decrypt(nonce, ciphertext, None)
                filename = file.filename.replace(".enc", "")
        except InvalidTag:
            return render_template(
                "index.html",
                error="Dekripsi gagal. Kata sandi salah atau file rusak",
            )

        temp = tempfile.NamedTemporaryFile(delete=False)
        temp.write(output)
        temp.close()

        return send_file(
            temp.name,
            as_attachment=True,
            download_name=filename
        )

    return render_template("index.html")

if __name__ == "__main__":
    app.run(debug=True)