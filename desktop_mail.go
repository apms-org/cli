package main

import (
	src "github.com/aaravmaloo/apm/src"
	"gopkg.in/gomail.v2"
)

func sendAPMMail(to, subject, title string, paragraphs []string, code string, tips []string) error {
	host, port, user, pass := apmSMTPConfig()
	m := gomail.NewMessage()
	m.SetHeader("From", user)
	m.SetHeader("To", to)
	m.SetHeader("Subject", subject)
	setAPMEmailBody(m, title, paragraphs, code, tips)
	return gomail.NewDialer(host, port, user, pass).DialAndSend(m)
}

func openInBrowser(url string) {
	_ = src.OpenURL(url)
}
