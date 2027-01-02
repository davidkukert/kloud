import { escapeHtml, copyText, showToast } from './utils.js';

export function renderGuideView(main, ctx) {
  const { state, setTopbar } = ctx;
  setTopbar('Guia S3 / CLI');
  const ep = state.s3PublicURL;
  const region = state.region;

  const snippets = [
    {
      title: 'AWS CLI',
      code: `export AWS_ACCESS_KEY_ID="SUA_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="SUA_SECRET_KEY"
export AWS_DEFAULT_REGION="${region}"

aws --endpoint-url ${ep} s3 ls
aws --endpoint-url ${ep} s3 mb s3://meu-bucket
aws --endpoint-url ${ep} s3 cp arquivo.pdf s3://meu-bucket/docs/arquivo.pdf --sse AES256
aws --endpoint-url ${ep} s3 presign s3://meu-bucket/docs/arquivo.pdf --expires-in 3600`,
    },
    {
      title: 'Go (aws-sdk-go-v2)',
      code: `cfg, err := config.LoadDefaultConfig(ctx,
    config.WithRegion("${region}"),
    config.WithCredentialsProvider(
        credentials.NewStaticCredentialsProvider("SUA_ACCESS_KEY", "SUA_SECRET_KEY", ""),
    ),
)
client := s3.NewFromConfig(cfg, func(o *s3.Options) {
    o.BaseEndpoint = aws.String("${ep}")
    o.UsePathStyle = true
})`,
    },
    {
      title: 'Python (boto3)',
      code: `import boto3

s3 = boto3.client(
    "s3",
    endpoint_url="${ep}",
    aws_access_key_id="SUA_ACCESS_KEY",
    aws_secret_access_key="SUA_SECRET_KEY",
    region_name="${region}",
)

s3.upload_file("foto.png", "meu-bucket", "imagens/foto.png")
url = s3.generate_presigned_url("get_object", Params={"Bucket": "meu-bucket", "Key": "imagens/foto.png"}, ExpiresIn=900)`,
    },
    {
      title: 'Node.js (@aws-sdk/client-s3)',
      code: `import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";

const s3 = new S3Client({
  region: "${region}",
  endpoint: "${ep}",
  forcePathStyle: true,
  credentials: { accessKeyId: "SUA_ACCESS_KEY", secretAccessKey: "SUA_SECRET_KEY" },
});

await s3.send(new PutObjectCommand({ Bucket: "meu-bucket", Key: "hello.txt", Body: "Olá Kloud!" }));`,
    },
    {
      title: 'rclone',
      code: `[kloud]
type = s3
provider = Other
access_key_id = SUA_ACCESS_KEY
secret_access_key = SUA_SECRET_KEY
region = ${region}
endpoint = ${ep}
force_path_style = true`,
    },
  ];

  main.innerHTML = `
    <div class="page-head">
      <div>
        <h1 class="page-title">Guia de Conexão S3</h1>
        <p class="page-desc">Endpoint ativo: <code style="font-family:var(--font-mono);color:var(--text);">${escapeHtml(ep)}</code> · Path-style habilitado por padrão.</p>
      </div>
    </div>
    ${snippets.map((s, idx) => `
      <section class="code-card">
        <div class="code-card-head">
          <span class="code-card-title">${escapeHtml(s.title)}</span>
          <button type="button" class="btn btn-secondary btn-sm" data-copy-snippet="${idx}">Copiar</button>
        </div>
        <pre class="code-block">${escapeHtml(s.code)}</pre>
      </section>
    `).join('')}
  `;

  main.querySelectorAll('[data-copy-snippet]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const idx = Number(btn.dataset.copySnippet);
      await copyText(snippets[idx].code);
      showToast(`${snippets[idx].title} copiado`);
    });
  });
}
