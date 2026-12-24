# TVStock v2.0.0 — APK e Atualizações Automáticas

O TVStock gerencia suas **TVs** por **Marca, Modelo, Número de Série, Número da O.S., Categoria personalizada, Coluna/Fileira (com Mapa de Posições) e Status**.

## Como configurar o botão "Pesquisar atualizações" no GitHub

1. Crie um repositório **público** no GitHub (ex.: `tvstock`).
2. Na pasta `/home/rfaael/.gemini/antigravity/scratch/estoque-tv`:
   ```bash
   git init
   git add .
   git commit -m "TVStock v2.0.0"
   git branch -M main
   git remote add origin https://github.com/SEU_USUARIO/tvstock.git
   git push -u origin main
   git tag v2.0.0
   git push origin v2.0.0
   ```
3. (Opcional, recomendado) Para que o GitHub Actions assine os APKs com a **mesma chave** da versão instalada no celular, adicione estes 4 secrets em **Settings → Secrets and variables → Actions**:
   - `ANDROID_KEYSTORE_BASE64` — conteúdo de `android-signing/tvstock-release.jks` em base64
   - `ANDROID_KEYSTORE_PASSWORD` — valor de `storePassword` em `android-signing/keystore.properties`
   - `ANDROID_KEY_ALIAS` — `tvstock`
   - `ANDROID_KEY_PASSWORD` — valor de `keyPassword` em `android-signing/keystore.properties`
4. Na aba **Releases**, o arquivo `TVStock-v2.0.0.apk` ficará disponível para download.
5. No app, basta ter `SEU_USUARIO/tvstock` em **App → Atualizações → Fonte de atualização** e tocar em **Pesquisar atualizações**.

*(Nunca envie a pasta `android-signing/` para o GitHub — ela já está protegida no `.gitignore`.)*
