package models

const (
	AlertAcknowledge = "acknowledge"
	AlertMute        = "mute"
)

// AlertAction identifies the person and exact alert or subscription for a
// capability. The Redis key also namespaces the token by its allowed action.
type AlertAction struct {
	UserID         int    `json:"user_id"`
	CVEID          int    `json:"cve_id"`
	Keyword        string `json:"keyword"`
	SubscriptionID int    `json:"subscription_id"`
}

func AlertActionKey(action, token string) string {
	return "alert_action_v2:" + action + ":" + token
}
