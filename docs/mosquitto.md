# Mosquitto com Docker Compose

Depois de preparar o `.env` pelo [início rápido](../README.md#início-rápido), volte à raiz do projeto. Crie a senha do usuário `mibomqtt` antes de iniciar os serviços. O comando pede a senha no terminal. Se já existir uma senha, mantenha o arquivo existente.

```sh
docker compose -f compose.yaml -f compose.mqtt.yaml run --rm --no-deps --user root mosquitto sh -ec 'test -f /mosquitto/data/passwords || { mosquitto_passwd -c /mosquitto/data/passwords mibomqtt && chown mosquitto:mosquitto /mosquitto/data/passwords; }'
```

Salve a mesma senha em `LOCAL_MQTT_PASSWORD` no `.env`. O Compose configura o endereço e o usuário usados pela bridge. A porta 1883 fica acessível apenas no host por padrão. Se o Home Assistant acessar pela rede, configure `MQTT_BIND_ADDRESS` com o IP privado do host e restrinja o acesso à porta.

```sh
docker compose -f compose.yaml -f compose.mqtt.yaml up -d --build
```

```sh
docker compose -f compose.yaml -f compose.mqtt.yaml logs -f intelbras-bridge
```

No Home Assistant, configure o endereço do broker acessível pela sua instalação, porta 1883, usuário `mibomqtt` e a senha criada. Se o Home Assistant estiver em outro contêiner, o loopback dele aponta para o próprio contêiner.
