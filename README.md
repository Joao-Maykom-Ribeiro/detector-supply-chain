# Detector de modelos e pacotes maliciosos

*English summary: a static, CPU-only scanner for malicious pickle/PyTorch models and PyPI/npm packages. It never unpickles, installs or runs what it examines. A first filter, not a guarantee. Results and limitations below.*

Examina modelos de IA (`.pkl`, `.pt`, `.pth`, `.joblib`, `.ckpt`, `.bin`) e pacotes de Python e npm (`.whl`, `.tar.gz`, `.tgz`, `.zip`) **sem abrir, instalar ou executar nada**. Também acha um modelo suspeito guardado dentro de um pacote.

É um projeto de estudo. Use como primeiro filtro, e não como garantia de segurança.

## Como usar

```
pip install -r requirements.txt
python detector.py pacote.tar.gz modelo.pkl
```

Com o `scikit-learn` instalado, ele reconhece mais modelos normais e dá menos alarme falso.

| Nível | O que quer dizer |
|---|---|
| SEGURO | Não achou nada fora do comum. Não é garantia. |
| AVISO | Faz algo na instalação, mas às claras, como chamar um compilador. |
| SUSPEITO | Faz algo que um arquivo normal raramente faz. |
| PERIGOSO | Tem sinais fortes de ataque. |

O programa termina com código 1 quando algum arquivo é SUSPEITO ou PERIGOSO.

## Resultados

| Prova | Detector | GuardDog 3.2.0 |
|---|---|---|
| Modelos suspeitos | 57 de 57 | não examina |
| Modelos normais: alarme falso | 8 de 53 | não examina |
| Pacotes: ataque ao instalar ou importar | 36 de 41 | 32 de 41 |
| Pacotes: ataque só quando usado | 13 de 27 | 12 de 27 |
| Pacotes normais: alarme falso | 27 de 505 | 100 de 505 |
| Modelo suspeito escondido num pacote | 10 de 10 | 1 de 10 |

Números de uma rodada do caderno `detector_final.ipynb`. Os totais dos modelos mudam um pouco com a versão do scikit-learn.

**Não há malware neste repositório.** Os ataques aos pacotes foram recriados a partir de relatos em texto do registro público [OSV](https://osv.dev), com a parte nociva trocada por ações sem efeito. Nenhum pacote malicioso foi baixado. As regras foram congeladas antes da leitura dos relatos dessa prova, e nada foi corrigido depois dela.

As provas não usam dados pessoais. Informações sobre a conta e o ambiente em que elas rodaram foram omitidas.

## Limitações

- O código verdadeiro dos ataques não foi testado. As recriações são simples e foram escritas por quem escreveu as regras, então o resultado real pode ser pior.
- Ele deixa passar metade dos ataques que só agem quando alguém usa o pacote.
- Não lê programas já compilados que vêm dentro do pacote.
- Não examina as dependências. É preciso examinar cada uma.
- Dá alarme falso em alguns pacotes do npm que rodam algo ao instalar, em bibliotecas que falam com Discord ou Telegram e em modelos de bibliotecas que ele não conhece.
- A comparação com o [GuardDog](https://github.com/DataDog/guarddog) vale só para esta prova.

## Como foi feito

Código, provas e textos foram escritos com ajuda do Claude, da Anthropic.

Licença MIT.
