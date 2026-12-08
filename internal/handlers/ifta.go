package handlers

// Page "IFTA Assurances": kilométrage mensuel par camion (rempli par jobs/Import_IFTA.py)
import (
	"Nadeau_Fuel_Server/internal/logger"
	"context"
	"database/sql"
	"net/http"
	"time"
)

func canViewIfta(session *SessionInfo) bool {
	if session == nil {
		return false
	}
	switch session.Role {
	case "admin", "superuser", "reports":
		return true
	}
	return false
}

func iftaAssurancesHandler(w http.ResponseWriter, r *http.Request) {
	session := GetSessionInfo(r)
	if !canViewIfta(session) {
		http.Redirect(w, r, "/home", http.StatusSeeOther)
		return
	}

	token, err := csrfManager.GenerateToken()
	if err != nil {
		logger.Info("Failed to generate CSRF token: " + err.Error())
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	csrfManager.SetTokenCookie(w, token)

	if err := tplIftaAssurances.Execute(w, makePageData(session, token)); err != nil {
		logger.Info("Error executing iftaAssurances template: " + err.Error())
	}
}

func iftaMillageHandler(w http.ResponseWriter, r *http.Request) {
	if !canViewIfta(GetSessionInfo(r)) {
		respondWithError(w, http.StatusForbidden, "Unauthorized")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	rows, err := db.QueryContext(ctx, `
		SELECT CONVERT(char(7), mois, 126), vehicleNo, isIfta,
		       CAST(odoDebutKm AS float), CAST(odoFinKm AS float), CAST(km AS float), statut
		FROM dbo.IftaMillageMensuel AS m
		WHERE NOT EXISTS (SELECT 1 FROM dbo.VehiculeIsaac AS v
		                  WHERE v.vehicleNo = m.vehicleNo AND v.vehicleGroupId = 4)
		ORDER BY mois DESC, vehicleNo`)
	if err != nil {
		logger.Info("Query error on iftaMillageHandler: " + err.Error())
		respondWithError(w, http.StatusInternalServerError, "Erreur de lecture")
		return
	}
	defer rows.Close()

	type rowOut struct {
		Mois      string   `json:"mois"`
		VehicleNo string   `json:"vehicleNo"`
		IsIfta    *bool    `json:"isIfta"`
		OdoDebut  *float64 `json:"odoDebutKm"`
		OdoFin    *float64 `json:"odoFinKm"`
		Km        *float64 `json:"km"`
		Statut    string   `json:"statut"`
	}
	out := make([]rowOut, 0, 4096)

	for rows.Next() {
		var (
			row              rowOut
			isIfta           sql.NullBool
			debut, fin, dist sql.NullFloat64
		)
		if err := rows.Scan(&row.Mois, &row.VehicleNo, &isIfta, &debut, &fin, &dist, &row.Statut); err != nil {
			logger.Info("Scan error on iftaMillageHandler: " + err.Error())
			respondWithError(w, http.StatusInternalServerError, "Erreur de lecture")
			return
		}
		if isIfta.Valid {
			row.IsIfta = &isIfta.Bool
		}
		if debut.Valid {
			row.OdoDebut = &debut.Float64
		}
		if fin.Valid {
			row.OdoFin = &fin.Float64
		}
		if dist.Valid {
			row.Km = &dist.Float64
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		logger.Info("Rows error on iftaMillageHandler: " + err.Error())
		respondWithError(w, http.StatusInternalServerError, "Erreur de lecture")
		return
	}

	respondWithJSON(w, http.StatusOK, out)
}
