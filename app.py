from flask import Flask, jsonify, request

from network_inspector.scanner import escanear
from network_inspector.sonda_tls import sondar

app = Flask(__name__)


@app.route("/")
def index():
    # Abre o painel (static/index.html)
    return app.send_static_file("index.html")


@app.route("/scan")
def scan():
    # Exemplo: http://127.0.0.1:5000/scan?alvo=127.0.0.1&inicio=1&fim=1024
    alvo = request.args.get("alvo", "127.0.0.1")

    try:
        inicio = int(request.args.get("inicio", 1))
        fim = int(request.args.get("fim", 1024))
    except ValueError:
        return jsonify({"erro": "inicio e fim devem ser números inteiros."}), 400

    try:
        return jsonify(escanear(alvo, inicio, fim))
    except ValueError as erro:
        return jsonify({"erro": str(erro)}), 400


@app.route("/probe")
def probe():
    # Exemplo: http://127.0.0.1:5000/probe?alvo=192.168.1.4&porta=853
    try:
        porta = int(request.args.get("porta", ""))
        if not 1 <= porta <= 65535:
            raise ValueError
    except ValueError:
        return jsonify({"erro": "porta deve ser um número entre 1 e 65535."}), 400

    try:
        return jsonify(sondar(request.args.get("alvo", ""), porta))
    except ValueError as erro:
        return jsonify({"erro": str(erro)}), 400


if __name__ == "__main__":
    # host 127.0.0.1 = só acessível no seu computador.
    # debug=True é útil para estudar, mas nunca use em produção.
    app.run(host="127.0.0.1", port=5000, debug=True)
