package worker

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/hibiken/asynq"
)

func TestEmailTaskHandlers(t *testing.T) {
	t.Run("EmailVerification_SuccessAndFailure", func(t *testing.T) {
		mockMailer := &EmailSenderMockV2{}
		w := &Worker{Mailer: mockMailer}
		payload, _ := json.Marshal(map[string]string{"email": "test@example.com", "token": "tok123"})
		task := asynq.NewTask("task:email_verification", payload)

		if err := w.handleEmailVerificationTask(context.Background(), task); err != nil {
			t.Fatalf("expected success, got %v", err)
		}
		if mockMailer.Count() != 1 {
			t.Errorf("expected 1 email to be sent, got %d", mockMailer.Count())
		}

		// A send failure is returned so asynq retries the task.
		mockMailer.Err = errors.New("mail error")
		err := w.handleEmailVerificationTask(context.Background(), task)
		if err == nil || errors.Is(err, asynq.SkipRetry) {
			t.Errorf("expected retryable error on send failure, got %v", err)
		}
	})

	t.Run("EmailChange_Success", func(t *testing.T) {
		mockMailer := &EmailSenderMockV2{}
		w := &Worker{Mailer: mockMailer}
		payload, _ := json.Marshal(map[string]string{
			"old_email": "test_old@example.com",
			"old_token": "tok_old",
			"new_email": "test_new@example.com",
			"new_token": "tok_new",
		})

		if err := w.handleEmailChangeTask(context.Background(), asynq.NewTask("task:email_change", payload)); err != nil {
			t.Fatalf("expected success, got %v", err)
		}
		if mockMailer.Count() != 2 {
			t.Errorf("expected 2 emails to be sent, got %d", mockMailer.Count())
		}
	})
}

func TestEmailSender_Coverage(t *testing.T) {
	t.Run("MissingConfig", func(t *testing.T) {
		sender := &RealEmailSender{}
		err := sender.SendEmail("to@example.com", "sub", "body")
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("InvalidRecipient", func(t *testing.T) {
		sender := &RealEmailSender{
			Host: "localhost",
			Port: "587",
			From: "from@example.com",
		}
		err := sender.SendEmail("invalid\n", "sub", "body")
		if err == nil {
			t.Error("expected error")
		}
	})
}

func TestWorker_sendVerificationEmail(t *testing.T) {
	t.Setenv("BASE_URL", "")
	mockMailer := &EmailSenderMock{}
	w := &Worker{
		Mailer: mockMailer,
	}

	t.Run("Success", func(t *testing.T) {
		mockMailer.Count = 0
		err := w.sendVerificationEmail("test@example.com", "token 123&")
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if mockMailer.Count != 1 {
			t.Errorf("expected 1 email to be sent, got %d", mockMailer.Count)
		}
		if mockMailer.LastTo != "test@example.com" {
			t.Errorf("expected LastTo to be test@example.com, got %v", mockMailer.LastTo)
		}
		if mockMailer.LastSubject != "Verify Your Email Address" {
			t.Errorf("expected LastSubject to be Verify Your Email Address, got %v", mockMailer.LastSubject)
		}
		if !strings.Contains(mockMailer.LastBody, "http://localhost:8080/verify-email?token=token+123%26") {
			t.Errorf("expected email body to contain correct link, got %v", mockMailer.LastBody)
		}
	})

	t.Run("CustomBaseURL", func(t *testing.T) {
		mockMailer.Count = 0
		// Set custom base url
		t.Setenv("BASE_URL", "https://custom.com")
		err := w.sendVerificationEmail("test3@example.com", "token789")
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if mockMailer.Count != 1 {
			t.Errorf("expected 1 email to be sent, got %d", mockMailer.Count)
		}
		if !strings.Contains(mockMailer.LastBody, "https://custom.com/verify-email?token=token789") {
			t.Errorf("expected email body to contain custom base url, got %v", mockMailer.LastBody)
		}
	})
}
