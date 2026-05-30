# PSEA-MIoT Prototype

This project implements the first three phases of the paper protocol:

- A. Initialization phase on the gateway node.
- B. MIoT device deployment phase using a software PUF profile.
- C. User registration phase using a smart-card-style local database.

The transport is MQTT through `paho-mqtt`. Cryptographic operations are prepared for `pycryptodome`; ECC/AES commands require it to be installed.

## Database Choice

Use SQLite for all three entities in the prototype:

- Gateway/laptop server: `gateway.db` as the source of truth for gateway secrets, enrolled sensors, user `X1` values, and audit events.
- IoT Raspberry Pi: `iot_device.db` as local device memory for `{Sid_j, c, K_s}` plus a private software-PUF seed.
- Client Raspberry Pi: `client.db` as the smart card for `{tau, X2, LV, LSid_j}`.

SQLite is best here because it is built into Python, reliable on Raspberry Pi, easy to back up, and needs no separate DB server. If you later deploy many users/devices, keep SQLite on the Pi nodes and upgrade only the gateway database to PostgreSQL.

## Install

```powershell
python -m pip install -r requirements.txt
```

If Windows user site-packages are not visible in your environment, install into the project-local vendor folder:

```powershell
python -m pip install --target .vendor -r requirements.txt
```

Make sure Mosquitto or another MQTT broker is running on the laptop server and port `1883` is reachable from both Raspberry Pis.

## A. Initialization Phase

Run on the laptop gateway:

```powershell
python -m psea_miot.gateway init --db data/gateway.db
python -m psea_miot.gateway public-params --db data/gateway.db
```

This creates:

- ECC curve/public key parameters: `E_p`, `Q`, and `PK_G`.
- Gateway user secret `s`.
- Gateway sensor secret `K_s`.
- Public crypto descriptors for `h(.)`, `E_k[.]`, and `D_k[.]`.

## B. MIoT Device Deployment Phase

Run this first on the IoT Raspberry Pi:

```bash
python -m psea_miot.iot_device enroll --sid sensor-001 --db data/iot_device.db --broker <gateway-ip>
```

Then run this on the laptop gateway:

```powershell
python -m psea_miot.gateway deploy-sensor --sid sensor-001 --db data/gateway.db --broker localhost --samples 8
```

Flow implemented:

1. Gateway chooses `Sid_j` and random challenge `c`.
2. IoT computes multiple software-PUF readings `R = PUF(c)`.
3. Gateway creates a threshold profile from the readings.
4. Gateway computes `K_i = h(canonical_PUF_profile || K_s)`.
5. Gateway stores `{Sid_j, K_i, PUF threshold profile}`.
6. IoT stores `{Sid_j, c, K_s}`.

## Software PUF Threshold

Because you are not using PUF hardware, the software PUF intentionally changes every execution. Each reading contains:

- `clock_jitter_ns`
- `memory_noise_ns`
- `temperature_mc`

During deployment, the gateway records several samples and stores mean plus tolerance for each feature. In the later mutual authentication phase, the IoT device should send a fresh PUF reading and the gateway should accept it only if each feature is inside its stored tolerance range.

## C. User Registration Phase

Keep the gateway registration service running on the laptop:

```powershell
python -m psea_miot.gateway serve --db data/gateway.db --broker localhost
```

Run on the client Raspberry Pi:

```bash
python -m psea_miot.client register \
  --uid user-001 \
  --password "change-this-password" \
  --biometric "thumbprint-demo-sample" \
  --db data/client.db \
  --broker <gateway-ip>
```

Flow implemented:

1. User sends `Uid_i` to the gateway.
2. Gateway computes `X1 = h(Uid_i || s)` and stores `X1`.
3. Gateway returns `X1`, public parameters, and `LSid_j`.
4. Client computes demo `Gen(Bio_i) -> (sigma, tau)`.
5. Client computes `X2 = X1 xor h(Uid_i || PW_i || sigma)`.
6. Client computes `LV = h(X1 || Uid_i || PW_i || sigma)`.
7. Client stores smart-card fields `{tau, X2, LV, LSid_j}` locally.

## D. Mutual Authentication And Key Exchange Phase

After registration, keep Mosquitto and the gateway service running on the laptop.

Run this on the IoT Raspberry Pi and keep it open:

```bash
python3 -m psea_miot.iot_device serve \
  --sid sensor-001 \
  --db "$HOME/psea_data/iot_device.db" \
  --broker <gateway-ip>
```

Run this on the client Raspberry Pi:

```bash
python3 -m psea_miot.client make \
  --uid user-001 \
  --password "change-this-password" \
  --biometric "thumbprint-demo-sample" \
  --sid sensor-001 \
  --db "$HOME/psea_data/client.db" \
  --broker <gateway-ip>
```

Flow implemented:

1. User smart card reconstructs `X1` and verifies `LV`.
2. User creates `PK_U`, derives `SKug_x`, encrypts `X3`, and sends `M1={PK_U,X3,T1}` to the gateway.
3. Gateway checks `T1`, decrypts `X3`, verifies `Uid_i` and `Sid_j` in its database, then derives `SKug_x`.
4. Gateway sends `M2={X4,V1,T2}` to the IoT device and `M3={X5,V2,T2}` to the user.
5. IoT verifies gateway using `K_i`, checks its live software-PUF reading against the enrolled threshold, and waits for `M4`.
6. User verifies gateway from `M3`, computes `M4={X7,V3,T3}`, and sends it to the IoT device.
7. IoT verifies the user, computes `SKusn`, and sends `M5={X9,V5,T4}` to the user.
8. User verifies the IoT device and stores the final session keys.

The three keys after MAKE are:

- User and gateway: `SKug_x`
- Gateway and IoT: `K_i`
- User and IoT: `SKusn`

Important: copy the updated code to the IoT Pi and redeploy the sensor once. The new deployment stores the PUF threshold profile in the IoT database, which the IoT service needs during MAKE.

## Notes

This is a research prototype. For real deployment, use MQTT over TLS, do enrollment over a trusted wired/provisioning channel, and replace the demo biometric helper with a real fuzzy extractor.
