# Ponto Amparo

Aplicativo de suporte remoto para Windows, baseado no RustDesk.

- [Página para receber suporte](https://mayckfu.github.io/ponto-amparo/)
- [Downloads para Windows](https://github.com/mayckfu/ponto-amparo/releases/latest)

Quem recebe atendimento abre o executável portátil, informa o código ao técnico e confirma o pedido de conexão. O pacote do técnico inclui um arquivo BAT para abrir o aplicativo após extrair o ZIP.

## Código-fonte

O portal está em `docs/` e o cliente em `client/`. O cliente inclui a revisão do RustDesk `c8fcee54fa301850cbe22190e0c2dc38ba4f67bf` com as alterações do Ponto Amparo e a revisão `4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae` do hbb_common em `client/libs/hbb_common`.

O cliente está sob a licença AGPL-3.0. A estrutura de compilação e as dependências do projeto estão em `client/`. Para o build Windows do Ponto Amparo foram usados Rust 1.75.0, Flutter 3.24.5, MSVC e vcpkg. O núcleo usa as features `flutter,hwcodec,vram`. A aplicação recebida é empacotada com `client/libs/portable/generate.py` e o executável Flutter interno deve se chamar `Ponto Amparo Suporte.exe` para selecionar o modo de recebimento.

O GitHub Pages serve somente o portal de download. As conexões remotas são estabelecidas pelo aplicativo.
