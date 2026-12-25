package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"unicode/utf8"

	"cve-tracker/internal/models"
	"cve-tracker/internal/security"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func generateInviteCode() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate random invite code: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func (a *App) TeamsHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	rows, err := a.Pool.Query(r.Context(), `
		SELECT t.id, t.name, t.invite_code, tm.role, t.created_at
		FROM teams t
		JOIN team_members tm ON t.id = tm.team_id
		WHERE tm.user_id = $1
		ORDER BY t.created_at DESC
	`, userID)
	if err != nil {
		log.Printf("TeamsHandler DB Error: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var teams []map[string]interface{}
	owned := map[int]map[string]interface{}{}
	for rows.Next() {
		var t models.Team
		var role string
		if err := rows.Scan(&t.ID, &t.Name, &t.InviteCode, &role, &t.CreatedAt); err != nil {
			log.Printf("Error scanning team row: %v", err)
			continue
		}
		team := map[string]interface{}{
			"ID":        t.ID,
			"Name":      t.Name,
			"Role":      role,
			"CreatedAt": t.CreatedAt,
		}
		// Only owners decide who gets in, so only they see the code.
		if role == "owner" {
			team["InviteCode"] = security.OpenSecret(t.InviteCode)
			owned[t.ID] = team
		}
		teams = append(teams, team)
	}
	if err := rows.Err(); err != nil {
		log.Printf("Error iterating team rows in TeamsHandler: %v", err)
	}
	if len(owned) > 0 {
		if err := a.addTeamMembers(r.Context(), userID, owned); err != nil {
			log.Printf("Error loading team members in TeamsHandler: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	a.RenderTemplate(w, r, "teams.html", map[string]interface{}{
		"Teams": teams,
	})
}

// addTeamMembers sets "Members" on each team the user owns: the members an owner can remove.
func (a *App) addTeamMembers(ctx context.Context, ownerID int, owned map[int]map[string]interface{}) error {
	rows, err := a.Pool.Query(ctx, `
		SELECT m.team_id, u.id, u.email
		FROM team_members m
		JOIN users u ON u.id = m.user_id
		JOIN team_members o ON o.team_id = m.team_id AND o.user_id = $1 AND o.role = 'owner'
		WHERE m.role <> 'owner'
		ORDER BY u.email
	`, ownerID)
	if err != nil {
		return err
	}
	defer rows.Close()
	members := map[int][]map[string]interface{}{}
	for rows.Next() {
		var teamID, id int
		var email string
		if err := rows.Scan(&teamID, &id, &email); err != nil {
			return err
		}
		members[teamID] = append(members[teamID], map[string]interface{}{"ID": id, "Email": email})
	}
	for teamID, list := range members {
		if team, ok := owned[teamID]; ok {
			team["Members"] = list
		}
	}
	return rows.Err()
}

// RotateInviteHandler replaces the invite code of a team the user owns.
func (a *App) RotateInviteHandler(w http.ResponseWriter, r *http.Request) {
	a.changeTeamAccess(w, r, 0)
}

// RemoveTeamMemberHandler removes a member from a team the user owns.
func (a *App) RemoveTeamMemberHandler(w http.ResponseWriter, r *http.Request) {
	memberID, err := strconv.Atoi(r.FormValue("user_id"))
	if err != nil || memberID <= 0 {
		a.SendResponse(w, r, false, "", "", "Invalid member ID")
		return
	}
	a.changeTeamAccess(w, r, memberID)
}

// changeTeamAccess gives a team a new invite code and, unless removeID is 0, removes
// that member. Both always go together: a removed member may still know the old code.
func (a *App) changeTeamAccess(w http.ResponseWriter, r *http.Request, removeID int) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		a.SendResponse(w, r, false, "", "", "Unauthorized")
		return
	}
	teamID, err := strconv.Atoi(r.FormValue("team_id"))
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Invalid team ID")
		return
	}
	inviteCode, err := generateInviteCode()
	if err != nil {
		log.Printf("changeTeamAccess: %v", err)
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	ctx := r.Context()
	tx, err := a.Pool.Begin(ctx)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The new code comes first: it locks the team row, so a join with the old code either
	// finished before (and its row is deleted below) or no longer finds the team.
	res, err := tx.Exec(ctx, `
		UPDATE teams SET invite_code = $1, invite_code_hash = $2
		WHERE id = $3 AND EXISTS (SELECT 1 FROM team_members WHERE team_id = $3 AND user_id = $4 AND role = 'owner')
	`, security.SealSecret(inviteCode), security.HashToken(inviteCode), teamID, userID)
	if err != nil {
		log.Printf("changeTeamAccess: %v", err)
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	if res.RowsAffected() == 0 {
		a.SendResponse(w, r, false, "", "", "Forbidden: only a team owner can do this")
		return
	}
	if removeID != 0 {
		res, err = tx.Exec(ctx, "DELETE FROM team_members WHERE team_id = $1 AND user_id = $2 AND role <> 'owner'", teamID, removeID)
		if err != nil {
			log.Printf("changeTeamAccess: %v", err)
			a.SendResponse(w, r, false, "", "", "Internal server error")
			return
		}
		if res.RowsAffected() == 0 {
			a.SendResponse(w, r, false, "", "", "Member not found")
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	if removeID != 0 {
		a.LogActivity(ctx, userID, "team_member_removed", fmt.Sprintf("Removed user ID %d from team ID %d", removeID, teamID), a.GetClientIP(r), r.UserAgent())
		a.SendResponse(w, r, true, "Member removed. The team has a new invite code.", "/teams", "")
		return
	}
	a.LogActivity(ctx, userID, "team_invite_rotated", fmt.Sprintf("New invite code for team ID %d", teamID), a.GetClientIP(r), r.UserAgent())
	a.SendResponse(w, r, true, "The team has a new invite code. The old one no longer works.", "/teams", "")
}

func (a *App) CreateTeamHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/teams", http.StatusFound)
		return
	}

	userID, ok := a.GetActiveUserID(r)
	if !ok {
		a.SendResponse(w, r, false, "", "", "Unauthorized")
		return
	}
	name := r.FormValue("name")
	if name == "" {
		a.SendResponse(w, r, false, "", "", "Team name is required")
		return
	}
	if utf8.RuneCountInString(name) > 100 {
		a.SendResponse(w, r, false, "", "", "Team name too long (max 100 characters)")
		return
	}

	inviteCode, err := generateInviteCode()
	if err != nil {
		log.Printf("CreateTeamHandler: %v", err)
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	tx, err := a.Pool.Begin(r.Context())
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	// The user-row lock serialises this user's concurrent creates for the count below.
	var owned int
	if _, err := tx.Exec(r.Context(), "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", userID); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	if err := tx.QueryRow(r.Context(), "SELECT COUNT(*) FROM team_members WHERE user_id = $1 AND role = 'owner'", userID).Scan(&owned); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	if owned >= maxOwnedTeams {
		a.SendResponse(w, r, false, "", "", fmt.Sprintf("Team limit reached (max %d teams per user)", maxOwnedTeams))
		return
	}

	var teamID int
	err = tx.QueryRow(r.Context(), "INSERT INTO teams (name, invite_code, invite_code_hash) VALUES ($1, $2, $3) RETURNING id", name, security.SealSecret(inviteCode), security.HashToken(inviteCode)).Scan(&teamID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			a.SendResponse(w, r, false, "", "", "Team name already exists")
			return
		}
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	_, err = tx.Exec(r.Context(), "INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, 'owner')", teamID, userID)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	a.LogActivity(r.Context(), userID, "team_created", fmt.Sprintf("Created team %q", name), a.GetClientIP(r), r.UserAgent())
	a.SendResponse(w, r, true, "Team created successfully", "/teams", "")
}

func (a *App) JoinTeamHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/teams", http.StatusFound)
		return
	}

	userID, ok := a.GetActiveUserID(r)
	if !ok {
		a.SendResponse(w, r, false, "", "", "Unauthorized")
		return
	}
	inviteCode := r.FormValue("invite_code")
	if inviteCode == "" {
		a.SendResponse(w, r, false, "", "", "Invite code is required")
		return
	}

	tx, err := a.Pool.Begin(r.Context())
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	// The share lock keeps the code from being replaced until this join is committed.
	var teamID int
	err = tx.QueryRow(r.Context(), "SELECT id FROM teams WHERE invite_code_hash = $1 FOR SHARE", security.HashToken(inviteCode)).Scan(&teamID)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Invalid invite code")
		return
	}

	cmdTag, err := tx.Exec(r.Context(), "INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING", teamID, userID)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	if cmdTag.RowsAffected() > 0 {
		a.LogActivity(r.Context(), userID, "team_joined", fmt.Sprintf("Joined team ID %d", teamID), a.GetClientIP(r), r.UserAgent())
		a.SendResponse(w, r, true, "Joined workspace successfully", "/teams", "")
	} else {
		a.SendResponse(w, r, true, "Already a member of this workspace", "/teams", "")
	}
}

func (a *App) LeaveTeamHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		a.SendResponse(w, r, false, "", "", "Method not allowed")
		return
	}

	userID, ok := a.GetActiveUserID(r)
	if !ok {
		a.SendResponse(w, r, false, "", "", "Unauthorized")
		return
	}
	teamIDStr := r.FormValue("team_id")
	teamID, err := strconv.Atoi(teamIDStr)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Invalid team ID")
		return
	}

	ctx := r.Context()
	tx, err := a.Pool.Begin(ctx)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The team row is locked first, like every other change of memberships: an owner who
	// deletes the account now must not pick this member as the next owner.
	if _, err := tx.Exec(ctx, "SELECT 1 FROM teams WHERE id = $1 FOR UPDATE", teamID); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	// Prevent orphaning: Check if user is the last owner with FOR UPDATE
	var role string
	err = tx.QueryRow(ctx, "SELECT role FROM team_members WHERE team_id = $1 AND user_id = $2 FOR UPDATE", teamID, userID).Scan(&role)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "You are not a member of this team")
		return
	}

	if role == "owner" {
		var ownerCount int
		err = tx.QueryRow(ctx, "SELECT COUNT(*) FROM team_members WHERE team_id = $1 AND role = 'owner'", teamID).Scan(&ownerCount)
		if err != nil {
			a.SendResponse(w, r, false, "", "", "Internal server error")
			return
		}
		if ownerCount <= 1 {
			a.SendResponse(w, r, false, "", "", "You are the last owner. Please promote another member to owner before leaving.")
			return
		}
	}

	_, err = tx.Exec(ctx, "DELETE FROM team_members WHERE team_id = $1 AND user_id = $2", teamID, userID)
	if err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	if err = tx.Commit(ctx); err != nil {
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	// Reset active team if it was the one left
	activeID, _ := a.GetActiveTeamID(r)
	if activeID == teamID {
		if err := a.SetActiveTeamID(w, r, 0, ""); err != nil {
			log.Printf("LeaveTeamHandler: failed to clear active team: %v", err)
			a.SendResponse(w, r, false, "", "", "Internal server error")
			return
		}
	}

	a.LogActivity(r.Context(), userID, "team_left", fmt.Sprintf("Left team ID %d", teamID), a.GetClientIP(r), r.UserAgent())
	a.SendResponse(w, r, true, "Left workspace", "/teams", "")
}

func (a *App) SwitchTeamHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	teamIDStr := r.FormValue("team_id")
	teamID, err := strconv.Atoi(teamIDStr)
	if err != nil {
		http.Error(w, "Bad Request: invalid team_id", http.StatusBadRequest)
		return
	}

	var teamName string
	if teamID != 0 {
		err := a.Pool.QueryRow(r.Context(), `
			SELECT t.name
			FROM teams t
			JOIN team_members tm ON t.id = tm.team_id
			WHERE tm.team_id = $1 AND tm.user_id = $2
		`, teamID, userID).Scan(&teamName)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				http.Error(w, "Forbidden", http.StatusForbidden)
			} else {
				log.Printf("SwitchTeamHandler membership query error: %v", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
			}
			return
		}
	}

	if err := a.SetActiveTeamID(w, r, teamID, teamName); err != nil {
		http.Error(w, "Failed to switch workspace", http.StatusInternalServerError)
		return
	}

	redirect := r.Referer()
	redirect = SafeRedirect(redirect, r.Host)

	http.Redirect(w, r, redirect, http.StatusFound) // #nosec G710
}
