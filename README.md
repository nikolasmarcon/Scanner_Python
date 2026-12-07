# Network Inspector

Scanner de portas TCP com painel web, feito em Python e Flask. Ele mostra quais portas estão abertas em um aparelho da sua rede local, classifica cada porta (esperada, atenção ou incomum) e permite **investigar** uma porta aberta para ver o certificado TLS que o serviço apresenta.

<!-- Adicione um print do painel em docs/painel.png e descomente a linha abaixo -->
<!-- ![Painel do Network Inspector](docs/painel.png) -->

> **Uso responsável:** use apenas em redes e aparelhos seus, ou com autorização expressa de quem os administra. A ferramenta recusa IPs públicos de propósito.

## Funcionalidades

- Scanner TCP com threads: varre até 1024 portas por vez.
- Trava de segurança: aceita apenas IPv4 local ou privado (`127.0.0.1`, `192.168.x.x`, `10.x.x.x`, `172.16.x.x`).
- Painel web com mapa de portas (um quadradinho por porta) e tabela de portas abertas.
- Selo de alerta por porta aberta: **esperada**, **atenção** ou **incomum**, com o motivo.
- Botão **Investigar**: faz um handshake TLS e mostra versão, cifra, dono e validade do certificado.
- API em JSON, que também pode ser usada sem o painel.

## Como rodar

Requisito: Python 3.11 ou mais novo.

```bash
# 1. Baixe o projeto e entre na pasta
git clone https://github.com/nikolasmarcon/Scanner_Python.git
cd Scanner_Python

# 2. (Recomendado) crie um ambiente virtual
python -m venv .venv
.venv\Scripts\activate        # Windows (cmd)
source .venv/bin/activate     # Linux e macOS

# 3. Instale as dependências
pip install -r requirements.txt

# 4. Suba o servidor
python app.py
```

Abra `http://127.0.0.1:5000` no navegador.

> No PowerShell do Windows, a ativação do ambiente virtual pode ser bloqueada por política de execução. Use o `cmd`, ou pule o passo 2.

## API

| Rota | Exemplo | O que faz |
| --- | --- | --- |
| `GET /scan` | `/scan?alvo=192.168.1.4&inicio=1&fim=1024` | Varre um intervalo de portas e devolve um resumo. |
| `GET /probe` | `/probe?alvo=192.168.1.4&porta=853` | Faz um handshake TLS e devolve o que o serviço apresenta. |

Exemplo de resposta do `/scan`:

```json
{
  "alvo": "127.0.0.1",
  "total_verificadas": 1024,
  "total_abertas": 2,
  "total_atencao": 2,
  "portas_abertas": [
    {"porta": 135, "estado": "aberta", "servico": "epmap", "nivel": "atencao", "motivo": "..."}
  ]
}
```

## Testes

Os testes usam apenas a biblioteca padrão do Python, então não precisam de instalação:

```bash
python -m unittest -v
```

## Estrutura

```
network-inspector/
├── app.py                    # servidor Flask (rotas /, /scan e /probe)
├── network_inspector/
│   ├── scanner.py            # varredura de portas e classificação
│   └── sonda_tls.py          # handshake TLS e leitura do certificado
├── static/index.html         # painel web
├── tests/                    # testes automatizados
└── requirements.txt
```

## Limitações

- Apenas IPv4 e apenas TCP.
- A classificação de alerta é uma estimativa feita pelo número da porta, não um veredito. Use o **Investigar** para ter contexto.
- A sonda só entende TLS; para outros protocolos ela tenta ler um banner de texto simples.
- A varredura é síncrona: a página espera até ela terminar.

## Estudo de caso: a porta 853 do meu iPhone

O NScanner_Python nasceu como exercício de estudo, mas ganhou novas funções depois de uma descoberta real: ao escanear um iPhone da minha própria rede, a porta 853 apareceu aberta. Esta seção conta como investiguei.

### O ponto de partida

A porta 853 é a porta padrão do DNS sobre TLS (consultas de DNS criptografadas). Eu não tinha VPN, app de DNS nem bloqueador de anúncios instalado no aparelho, então o resultado me pareceu estranho. Como comparação, o scan do meu computador (Windows) mostrou apenas as portas 135 e 445, esperadas nesse sistema.

### Como investiguei

1. **Configurações do aparelho:** sem VPN conectada, sem perfil de configuração instalado e com o DNS em modo Automático.
2. **Conferência do alvo:** o IP escaneado era mesmo o do iPhone.
3. **Reinício sem apps abertos:** a porta continuou aberta, o que descartou um app em segundo plano.
4. **Sonda TLS:** criei um script que conecta na porta e mostra o certificado do serviço. A primeira tentativa deu timeout porque o iPhone estava fora da rede naquele momento. Depois de reconectá-lo, a sonda respondeu.

### O que a sonda mostrou

- Responde TLS 1.3, com certificado **autoassinado**.
- Assunto do certificado: `com.apple.dnssd-proxy`, da Apple Inc. (unidade Networking).
- Validade de um ano, com emissão recente.

### Conclusão e riscos

O conjunto das evidências é coerente com um serviço nativo da Apple de descoberta de serviços na rede (DNS-SD). Um certificado autoassinado sozinho não prova a identidade do dono, e não confirmei na documentação oficial da Apple por que o aparelho mantém esse serviço ativo. Por isso trato a conclusão como provável, e não como certa.

O risco avaliado é baixo para uma rede doméstica: o IP é privado, então, pelo IPv4, só aparelhos no mesmo Wi-Fi alcançam a porta. Os pontos de atenção são uma falha no próprio serviço, o vazamento de informações sobre o aparelho e a rede, e o IPv6 (se o firewall do roteador estiver desativado, o serviço poderia ficar exposto). Não verifiquei o IPv6.

### O que a investigação gerou no projeto

- A **sonda TLS** e o botão **Investigar** do painel.
- Os **selos de alerta** (esperada, atenção, incomum), com a ressalva de que são uma estimativa pelo número da porta, e não um veredito.

### O que aprendi

- Um resultado isolado não responde nada: foi preciso cruzar configurações, reinício e certificado.
- Antes de interpretar um resultado estranho, vale confirmar se o alvo estava mesmo online.
- As ferramentas dão pistas, e a conclusão vem da análise de quem as usa.

### Limitações da investigação

- Não repeti o scan com o iPhone desconectado para descartar de vez um falso positivo.
- Não comparei com outro aparelho Apple.

> Projeto de estudo desenvolvido com apoio de IA (Claude). O uso das ferramentas e a investigação foram feitos por mim, apenas em rede e aparelhos meus.

## Roadmap

- [ ] Descoberta de dispositivos na sub-rede
- [ ] Histórico de scans e alerta de portas novas
- [ ] Exportar relatório em JSON e CSV
- [ ] Banner grabbing para HTTP e SSH
- [ ] Suporte a IPv6
- [ ] Teste do caminho TLS com certificado gerado no teste

## Licença

MIT. Veja o arquivo [LICENSE](LICENSE).
