package mailer

import (
	"context"
	"fmt"
	"html"
)

func renderEmailHTML(title, preheader, bodyHTML, ctaLabel, ctaURL string) string {
	btn := ""
	if ctaLabel != "" && ctaURL != "" {
		btn = fmt.Sprintf(
			`<p style="margin:24px 0"><a href="%s" style="display:inline-block;background:#14b8a6;color:#0b1110;text-decoration:none;font-weight:600;padding:12px 22px;border-radius:8px">%s</a></p><p style="font-size:12px;color:#8e8e93;word-break:break-all">Ou acesse: <a href="%s" style="color:#2dd4bf">%s</a></p>`,
			html.EscapeString(ctaURL),
			html.EscapeString(ctaLabel),
			html.EscapeString(ctaURL),
			html.EscapeString(ctaURL),
		)
	}
	return fmt.Sprintf(`<!doctype html>
<html lang="pt-BR">
<body style="margin:0;padding:24px;background:#111111;color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif">
  <div style="display:none;max-height:0;overflow:hidden">%s</div>
  <table role="presentation" width="100%%" cellspacing="0" cellpadding="0">
    <tr><td align="center">
      <table role="presentation" width="100%%" style="max-width:560px;background:#171717;border:1px solid #262626;border-radius:12px;padding:32px" cellspacing="0" cellpadding="0">
        <tr><td>
          <div style="font-size:18px;font-weight:700;letter-spacing:-0.02em;color:#2dd4bf;margin-bottom:18px">kloud <span style="color:#71717a;font-weight:500;font-size:13px">Object Storage S3</span></div>
          <h1 style="margin:0 0 12px;font-size:20px;color:#f4f4f5">%s</h1>
          <div style="font-size:14px;line-height:1.6;color:#d4d4d8">%s</div>
          %s
          <hr style="border:0;border-top:1px solid #262626;margin:28px 0 14px" />
          <p style="margin:0;font-size:12px;color:#71717a">Este é um e-mail automático enviado pelo Kloud. Se você não solicitou esta ação, pode ignorar esta mensagem.</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`, html.EscapeString(preheader), html.EscapeString(title), bodyHTML, btn)
}

func (s *Service) SendVerifyEmail(ctx context.Context, to, username, verifyURL string) error {
	subject := "Confirme seu e-mail no Kloud"
	text := fmt.Sprintf("Olá, %s!\n\nConfirme seu endereço de e-mail acessando o link abaixo:\n%s\n\nO link expira em 24 horas.\n", username, verifyURL)
	body := fmt.Sprintf("<p>Olá, <strong>%s</strong>!</p><p>Para ativar completamente sua conta no Kloud, confirme seu endereço de e-mail clicando no botão abaixo. O link expira em 24 horas.</p>", html.EscapeString(username))
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML("Confirme seu e-mail", "Ative sua conta no Kloud", body, "Confirmar e-mail", verifyURL),
	})
}

func (s *Service) SendWelcomeEmail(ctx context.Context, to, username, consoleURL string) error {
	subject := "Bem-vindo ao Kloud"
	text := fmt.Sprintf("Olá, %s!\n\nSua conta no Kloud foi criada com sucesso. Acesse o console:\n%s\n", username, consoleURL)
	body := fmt.Sprintf("<p>Olá, <strong>%s</strong>!</p><p>Sua conta no Kloud está pronta. Você já pode criar buckets S3, gerar chaves de acesso com escopo e configurar domínios personalizados.</p>", html.EscapeString(username))
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML("Bem-vindo ao Kloud", "Sua conta S3 está pronta", body, "Abrir Console", consoleURL),
	})
}

func (s *Service) SendPasswordResetEmail(ctx context.Context, to, username, resetURL string, ttlMinutes int) error {
	if ttlMinutes <= 0 {
		ttlMinutes = 60
	}
	subject := "Redefinição de senha no Kloud"
	text := fmt.Sprintf("Olá, %s!\n\nRecebemos uma solicitação para redefinir sua senha. Use o link abaixo (válido por %d minutos):\n%s\n", username, ttlMinutes, resetURL)
	body := fmt.Sprintf("<p>Olá, <strong>%s</strong>!</p><p>Recebemos uma solicitação para redefinir sua senha. O link abaixo é válido por <strong>%d minutos</strong> e pode ser usado apenas uma vez.</p>", html.EscapeString(username), ttlMinutes)
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML("Redefinição de senha", "Crie uma nova senha no Kloud", body, "Redefinir senha", resetURL),
	})
}

func (s *Service) SendOrgInviteEmail(ctx context.Context, to, orgName, inviterName, role, acceptURL string) error {
	subject := fmt.Sprintf("Convite para a organização %s no Kloud", orgName)
	text := fmt.Sprintf("Você foi convidado por %s para participar da organização %s com o papel %s.\n\nAceite o convite em:\n%s\n", inviterName, orgName, role, acceptURL)
	body := fmt.Sprintf("<p><strong>%s</strong> convidou você para participar da organização <strong>%s</strong> no Kloud com o papel <code>%s</code>.</p>", html.EscapeString(inviterName), html.EscapeString(orgName), html.EscapeString(role))
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML("Convite para equipe", "Participe de "+orgName, body, "Aceitar convite", acceptURL),
	})
}

func (s *Service) SendInvoiceCreated(ctx context.Context, to, orgName, invoiceNumber, totalBRL, dueDate, invoiceURL string) error {
	subject := fmt.Sprintf("Nova fatura %s — %s", invoiceNumber, totalBRL)
	text := fmt.Sprintf("A fatura %s da organização %s no valor de %s foi gerada com vencimento em %s.\n\nAcesse:\n%s\n", invoiceNumber, orgName, totalBRL, dueDate, invoiceURL)
	body := fmt.Sprintf("<p>Uma nova fatura foi emitida para <strong>%s</strong>:</p><p><strong>Fatura:</strong> %s<br/><strong>Valor:</strong> %s<br/><strong>Vencimento:</strong> %s</p>", html.EscapeString(orgName), html.EscapeString(invoiceNumber), html.EscapeString(totalBRL), html.EscapeString(dueDate))
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML("Nova fatura disponível", invoiceNumber+" — "+totalBRL, body, "Ver e pagar fatura", invoiceURL),
	})
}

func (s *Service) SendInvoicePaid(ctx context.Context, to, orgName, invoiceNumber, totalBRL, method string) error {
	subject := fmt.Sprintf("Pagamento confirmado — %s", invoiceNumber)
	text := fmt.Sprintf("Confirmamos o pagamento da fatura %s (%s) da organização %s via %s.\n", invoiceNumber, totalBRL, orgName, method)
	body := fmt.Sprintf("<p>Recebemos a confirmação de pagamento para <strong>%s</strong>:</p><p><strong>Fatura:</strong> %s<br/><strong>Valor:</strong> %s<br/><strong>Método:</strong> %s</p>", html.EscapeString(orgName), html.EscapeString(invoiceNumber), html.EscapeString(totalBRL), html.EscapeString(method))
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML("Pagamento confirmado", invoiceNumber+" quitada", body, "", ""),
	})
}

func (s *Service) SendBillingAlert(ctx context.Context, to, orgName, kind, detail string) error {
	title := "Aviso de cobrança"
	switch kind {
	case "warning":
		title = "Uso próximo da franquia"
	case "exceeded":
		title = "Franquia do plano excedida"
	case "suspended":
		title = "Conta suspensa por inadimplência"
	}
	subject := fmt.Sprintf("[Kloud] %s — %s", title, orgName)
	text := fmt.Sprintf("%s (%s):\n%s\n", title, orgName, detail)
	body := fmt.Sprintf("<p><strong>Organização:</strong> %s</p><p>%s</p>", html.EscapeString(orgName), html.EscapeString(detail))
	return s.Send(ctx, Message{
		To:      to,
		Subject: subject,
		Text:    text,
		HTML:    renderEmailHTML(title, detail, body, "", ""),
	})
}
