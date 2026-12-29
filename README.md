# detection-as-code — regras Sigma testadas

[![CI](https://github.com/uffael/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/uffael/detection-as-code/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-050505?style=flat-square&logo=python&logoColor=white&labelColor=050505)
![Sigma](https://img.shields.io/badge/regras-Sigma-050505?style=flat-square&labelColor=050505)
![MITRE](https://img.shields.io/badge/mapeamento-MITRE%20ATT%26CK-050505?style=flat-square&labelColor=050505)

Regras de detecção no formato [Sigma](https://sigmahq.io/), mapeadas para o
[MITRE ATT&CK](https://attack.mitre.org/), com um motor de teste em Python que
valida cada regra contra eventos sintéticos de ataque **e** de uso normal —
detecção tratada como código: versionada, testada e com CI.

> Regras defensivas para o seu próprio ambiente/lab. Os eventos de amostra
> são sintéticos; nenhum sistema real foi atacado para gerar este material.

## Regras

| Regra | Detecta | MITRE | Nível |
|---|---|---|---|
| `lnx_process_from_temp_dir` | Processo rodando de `/tmp`, `/dev/shm`, `/var/tmp` | T1059 | high |
| `lnx_reverse_shell_dev_tcp` | Reverse shell via `/dev/tcp` | T1059.004 | critical |
| `lnx_download_and_execute` | `curl`/`wget` baixando de URL externa | T1105 | high |
| `lnx_cron_persistence` | Persistência via cron | T1053.003 | medium |
| `web_sql_injection_attempt` | SQL injection na query string | T1190 | high |
| `web_scanner_user_agent` | User-Agent de scanner (sqlmap, nikto…) | T1595 | medium |

## Como rodar

```bash
pip install -r requirements.txt
python3 engine.py
```

Saída contra as amostras em `samples/events.jsonl` (6 ataques, 4 usos normais):

```text
6 regras x 10 eventos

[ALERTA] Processo Executado de Diretório Temporário  (nível: high)
         evento: malware rodando de /tmp
[ALERTA] Possível Reverse Shell via /dev/tcp  (nível: critical)
         evento: reverse shell bash
[ALERTA] Download e Execução via curl/wget  (nível: high)
[ALERTA] Persistência via Cron  (nível: medium)
[ALERTA] Tentativa de SQL Injection em URL  (nível: high)
[ALERTA] User-Agent de Scanner Conhecido  (nível: medium)
[ ok ]   sem alerta — uso normal: editor
[ ok ]   sem alerta — uso normal: navegador
[ ok ]   sem alerta — uso normal: apt update
[ ok ]   sem alerta — uso normal: processo do sistema

Resumo: 6/10 eventos geraram alerta
```

## Testes

```bash
python3 -m unittest discover -s tests -v
```

A suíte garante que cada regra dispara no seu evento de ataque, que nenhum
evento benigno gera falso positivo e que toda regra tem técnica MITRE mapeada.
O CI roda em Python 3.11 e 3.12 a cada push.

## Estrutura

```text
rules/     regras Sigma (.yml), uma por técnica
samples/   eventos sintéticos rotulados (ataque e benigno)
engine.py  motor mínimo de avaliação (subconjunto do Sigma)
tests/     testes do motor e das regras
```

O `engine.py` implementa um subconjunto do Sigma (`selection`, `filter`,
`contains`/`startswith`/`endswith`, `|all`) só para testar as regras sem um
SIEM. Para produção, converta com [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
para a linguagem da sua plataforma (Splunk, Elastic, Sentinel…).

## Próximos passos

- Regras de correlação (ex.: força bruta SSH = N falhas em X minutos)
- Conversão automática para SPL/KQL no CI
- Novas fontes: autenticação Linux, DNS, proxy
