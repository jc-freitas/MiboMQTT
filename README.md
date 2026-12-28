# MiboMQTT

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Home Assistant](https://img.shields.io/badge/Home%20Assistant-MQTT-18BCF2?logo=homeassistant&logoColor=white)
![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

> **Atenção. Use por sua conta e risco.** O uso deste software pode levar à suspensão ou ao banimento da conta Mibo Smart ou à inclusão do dispositivo em uma lista de bloqueio. O autor não se responsabiliza por esses bloqueios nem pelas consequências do uso.

Integra dispositivos Mibo ao Home Assistant via MQTT. **A Intelbras MLS 4100 é o único modelo testado** e oferece controle de liga/desliga, brilho, cor e temperatura de cor. Outros dispositivos Mibo são candidatos a futuras integrações. Contribuições para testar e adicionar novos modelos são bem-vindas.

**Projeto independente, sem vínculo, afiliação, patrocínio ou endosso da Intelbras.**

## Início rápido

Você precisa de uma lâmpada cadastrada no Mibo Smart, Home Assistant com a integração MQTT e Docker Compose. A lâmpada depende da nuvem.

```sh
git clone https://github.com/jc-freitas/MiboMQTT.git
```

```sh
cd MiboMQTT
```

```sh
cp .env.example .env
```

Gere o UUID da bridge na primeira configuração.

```sh
python -c 'from pathlib import Path; from uuid import uuid4; p = Path(".env"); s = p.read_text(); p.write_text(s.replace("INTELBRAS_TERMINAL_ID=replace-with-stable-uuid", f"INTELBRAS_TERMINAL_ID={uuid4()}", 1)) if "INTELBRAS_TERMINAL_ID=replace-with-stable-uuid" in s else None'
```

Preencha o login do Mibo Smart e os dados do broker (`LOCAL_MQTT_*`) no `.env`. Se você ainda não tem um broker MQTT, veja como [rodar o Mosquitto com Docker Compose](docs/mosquitto.md).

```sh
docker compose up -d --build
```

```sh
docker compose logs -f intelbras-bridge
```

## Selecionar lâmpadas

No `.env`, informe os nomes que aparecem no Mibo Smart, separados por vírgulas. Use nomes diferentes para cada lâmpada. O mesmo contêiner atende todas as lâmpadas selecionadas.

```dotenv
INTELBRAS_DEVICE_NAMES='Sala,Quarto'
```

**`PRODUCT_ID` e `DEVICE_ID` são opcionais.** Se preferir selecionar uma lâmpada pelos IDs, consulte a lista e copie o par da mesma entrada para o `.env`.

```sh
docker compose run --rm --build intelbras-bridge python bridge.py --list-devices
```

Com Python, instale as dependências no seu ambiente e exporte `INTELBRAS_USERNAME`, `INTELBRAS_PASSWORD` e `INTELBRAS_TERMINAL_ID`.

```sh
python -m pip install -r requirements.txt
```

```sh
python bridge.py --list-devices
```

## Conexão

A bridge valida o certificado e o hostname do broker da nuvem com a [Dahua Root CA](certs/dahua-root-ca.pem). Para usar outra CA confiável, monte o arquivo no contêiner e configure `CLOUD_CA_FILE`. O MQTT entre a bridge e o broker local usa texto claro. Mantenha esse broker em rede privada e restrita.

A conexão da lâmpada com a nuvem usa MQTT sobre TLS com certificate pinning no firmware observado. A bridge não modifica o firmware.

## Licença

O código é distribuído sob a [licença MIT](LICENSE).
