package handlers

// Endpoints filtrés et paginés de la page Prix Fuel.
// Une page = 14 jours avec données, 2 semaines ou 1 mois. Les années tiennent sur une page.
// Jours et semaines lisent les vues v_PrixFuel_*; mois et années sont agrégés
// à partir des transactions avec la même logique que les vues.

import (
	"Nadeau_Fuel_Server/internal/logger"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	prixFuelDaysPerPage  = 14
	prixFuelWeeksPerPage = 2
	prixFuelMonthPerPage = 1
	prixFuelYearsPerPage = 1000 // toutes les années
)

type prixFuelColumn struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Diff  bool   `json:"diff"`
}

type prixFuelSource struct {
	period string // jour, semaine, mois ou annee
	view   string // vide pour mois et annee
	dims   []string
}

// Liste fermée: aucun nom de vue ni de colonne ne vient de l'utilisateur.
var prixFuelSources = map[string]prixFuelSource{
	"global|jour":        {view: "v_PrixFuel_Diff_GlobalJour"},
	"global|semaine":     {view: "v_PrixFuel_Diff_GlobalSemaine"},
	"region|jour":        {view: "v_PrixFuel_DiffRegionJour", dims: []string{"Region"}},
	"region|semaine":     {view: "v_PrixFuel_DiffRegionSemaine", dims: []string{"Region"}},
	"ville|jour":         {view: "v_PrixFuel_Diff_Jour", dims: []string{"Region", "Ville"}},
	"ville|semaine":      {view: "v_PrixFuel_Diff_semaine", dims: []string{"Region", "Ville"}},
	"prixRegion|jour":    {view: "v_PrixFuel_RegionJour", dims: []string{"Region", "Petroliere"}},
	"prixRegion|semaine": {view: "v_PrixFuel_RegionSemaine", dims: []string{"Region", "Petroliere"}},
	"prix|jour":          {view: "v_PrixFuel_Jour", dims: []string{"Region", "Ville", "Petroliere"}},
	"prix|semaine":       {view: "v_PrixFuel_semaine", dims: []string{"Region", "Ville", "Petroliere"}},
}

var prixFuelDimLabels = map[string]string{"Region": "Région", "Ville": "Ville", "Petroliere": "Pétrolière"}

func (s prixFuelSource) has(dim string) bool {
	for _, d := range s.dims {
		if d == dim {
			return true
		}
	}
	return false
}

func lookupPrixFuelSource(typ, periode string) (prixFuelSource, bool) {
	if periode == "mois" || periode == "annee" {
		daily, ok := prixFuelSources[typ+"|jour"]
		return prixFuelSource{period: periode, dims: daily.dims}, ok
	}
	src, ok := prixFuelSources[typ+"|"+periode]
	src.period = periode
	return src, ok
}

func (s prixFuelSource) perPage() int {
	switch s.period {
	case "semaine":
		return prixFuelWeeksPerPage
	case "mois":
		return prixFuelMonthPerPage
	case "annee":
		return prixFuelYearsPerPage
	}
	return prixFuelDaysPerPage
}

// aggregatedSource construit la sous-requête mensuelle ou annuelle (équivalent d'une vue).
func aggregatedSource(typ string, src prixFuelSource) string {
	groups := []string{"[Annee]"}
	if src.period == "mois" {
		groups = append(groups, "[Mois]")
	}
	for _, d := range src.dims {
		groups = append(groups, "["+d+"]")
	}
	groupList := strings.Join(groups, ", ")

	base := "SELECT YEAR(t.DateSeul) AS Annee, MONTH(t.DateSeul) AS Mois, n.Region AS Region, " +
		"ISNULL(n.NormalizedCity, t.Ville) AS Ville, oc.Banner AS Petroliere, CAST(t.Prix AS DECIMAL(10,4)) AS Prix " +
		"FROM dbo.Transactions AS t " +
		"JOIN dbo.Cartes AS c ON t.FK_Cardid = c.Cardid " +
		"JOIN dbo.OilCo AS oc ON c.FK_OilCoid = oc.id " +
		"LEFT JOIN dbo.CityNormalization AS n ON t.Ville = n.SupplierCity " +
		"WHERE t.Type = 'DIESEL'"
	if typ == "region" || typ == "prixRegion" {
		base += " AND n.Region IS NOT NULL"
	}

	if typ == "prix" || typ == "prixRegion" {
		return "(SELECT " + groupList + ", CAST(AVG(Prix) AS DECIMAL(10,4)) AS PrixMoyen FROM (" + base + ") AS b " +
			"GROUP BY " + groupList + ") AS src"
	}

	avg := func(banner string) string {
		return "CAST(AVG(CASE WHEN Petroliere = '" + banner + "' THEN Prix END) AS DECIMAL(10,4))"
	}
	selects := []string{groupList, avg("Harnois") + " AS Prix_Harnois"}
	for _, p := range []string{"Esso", "Petro", "Ultramar", "Irving", "Belisle"} {
		selects = append(selects, avg("Harnois")+" - "+avg(p)+" AS Diff_"+p)
	}
	return "(SELECT " + strings.Join(selects, ", ") + " FROM (" + base + ") AS b " +
		"GROUP BY " + groupList +
		" HAVING COUNT(CASE WHEN Petroliere = 'Harnois' THEN 1 END) > 0" +
		" AND COUNT(CASE WHEN Petroliere <> 'Harnois' THEN 1 END) > 0) AS src"
}

// buildPrixFuelQuery retourne la requête, ses paramètres et la description des colonnes.
func buildPrixFuelQuery(typ string, src prixFuelSource, region, ville, date string, page int) (string, []any, []prixFuelColumn) {
	var cols []prixFuelColumn
	var exprs []string
	add := func(key, label, expr string, diff bool) {
		cols = append(cols, prixFuelColumn{Key: key, Label: label, Diff: diff})
		exprs = append(exprs, expr)
	}

	perPage := src.perPage()
	from := "dbo." + src.view
	var periodOrder string
	switch src.period {
	case "jour":
		periodOrder = "[Date] DESC"
		add("Date", "Date", "[Date]", false)
	case "semaine":
		periodOrder = "[Annee] DESC, [Semaine] DESC"
		add("Annee", "Année", "[Annee]", false)
		add("Semaine", "Semaine", "[Semaine]", false)
	case "mois":
		from = aggregatedSource(typ, src)
		periodOrder = "[Annee] DESC, [Mois] DESC"
		add("Annee", "Année", "[Annee]", false)
		add("Mois", "Mois", "[Mois]", false)
	case "annee":
		from = aggregatedSource(typ, src)
		periodOrder = "[Annee] DESC"
		add("Annee", "Année", "[Annee]", false)
	}
	for _, d := range src.dims {
		add(d, prixFuelDimLabels[d], "["+d+"]", false)
	}
	if typ == "prix" || typ == "prixRegion" {
		add("PrixMoyen", "Prix moyen", "[PrixMoyen]", false)
	} else {
		add("Prix_Harnois", "Prix moyen Harnois", "[Prix_Harnois]", false)
		for _, p := range []string{"Esso", "Petro", "Ultramar", "Irving", "Belisle"} {
			add("Diff_"+p, "Diff. "+p, "CAST([Diff_"+p+"] * 100 AS decimal(10,2))", true)
		}
	}

	selectList := make([]string, len(cols))
	names := make([]string, len(cols))
	for i, c := range cols {
		selectList[i] = exprs[i] + " AS [" + c.Key + "]"
		names[i] = "[" + c.Key + "]"
	}

	where := []string{"1 = 1"}
	args := []any{
		sql.Named("from", page*perPage+1),
		sql.Named("to", (page+1)*perPage),
	}
	if region != "" && src.has("Region") {
		where = append(where, "[Region] = @region")
		args = append(args, sql.Named("region", region))
	}
	if ville != "" && src.has("Ville") {
		where = append(where, "[Ville] = @ville")
		args = append(args, sql.Named("ville", ville))
	}
	if date != "" {
		switch src.period {
		case "jour":
			where = append(where, "[Date] = CAST(@date AS date)")
		case "semaine":
			// Même règle que les vues hebdomadaires: semaine ISO et année ISO
			where = append(where, "[Annee] = YEAR(DATEADD(DAY, 26 - DATEPART(ISO_WEEK, CAST(@date AS date)), CAST(@date AS date)))"+
				" AND [Semaine] = DATEPART(ISO_WEEK, CAST(@date AS date))")
		case "mois":
			where = append(where, "[Annee] = YEAR(CAST(@date AS date)) AND [Mois] = MONTH(CAST(@date AS date))")
		case "annee":
			where = append(where, "[Annee] = YEAR(CAST(@date AS date))")
		}
		args = append(args, sql.Named("date", date))
	}

	order := []string{"rk"}
	for _, d := range src.dims {
		order = append(order, "["+d+"]")
	}

	query := "WITH f AS (SELECT " + strings.Join(selectList, ", ") +
		", DENSE_RANK() OVER (ORDER BY " + periodOrder + ") AS rk FROM " + from +
		" WHERE " + strings.Join(where, " AND ") + "), " +
		"g AS (SELECT *, MAX(rk) OVER () AS maxRk FROM f) " +
		"SELECT " + strings.Join(names, ", ") + ", maxRk FROM g WHERE rk BETWEEN @from AND @to " +
		"ORDER BY " + strings.Join(order, ", ")

	return query, args, cols
}

func prixFuelDataHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !IsAdmin(r) && !IsSuperUser(r) {
		respondWithError(w, http.StatusForbidden, "Unauthorized")
		return
	}

	q := r.URL.Query()
	typ := q.Get("type")
	src, ok := lookupPrixFuelSource(typ, q.Get("periode"))
	if !ok {
		http.Error(w, "type ou periode invalide", http.StatusBadRequest)
		return
	}
	date := q.Get("date")
	if date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			http.Error(w, "date invalide", http.StatusBadRequest)
			return
		}
	}
	page, err := strconv.Atoi(q.Get("page"))
	if err != nil || page < 0 || page > 10000 {
		page = 0
	}

	query, args, cols := buildPrixFuelQuery(typ, src, q.Get("region"), q.Get("ville"), date, page)

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		http.Error(w, "query error", http.StatusInternalServerError)
		logger.Info("Query error on prixFuelDataHandler: " + err.Error())
		return
	}
	defer rows.Close()

	out := make([][]any, 0, 256)
	maxRank := 0
	for rows.Next() {
		values := make([]any, len(cols))
		dest := make([]any, len(cols)+1)
		for i := range values {
			dest[i] = &values[i]
		}
		dest[len(cols)] = &maxRank
		if err := rows.Scan(dest...); err != nil {
			http.Error(w, "scan error", http.StatusInternalServerError)
			logger.Info("Scan error on prixFuelDataHandler: " + err.Error())
			return
		}
		for i, v := range values {
			switch t := v.(type) {
			case []byte: // les colonnes decimal arrivent en []byte
				values[i] = string(t)
			case time.Time:
				values[i] = t.Format("2006-01-02")
			}
		}
		out = append(out, values)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "rows error", http.StatusInternalServerError)
		logger.Info("Rows error on prixFuelDataHandler: " + err.Error())
		return
	}

	perPage := src.perPage()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"columns":    cols,
		"rows":       out,
		"page":       page,
		"totalPages": (maxRank + perPage - 1) / perPage,
	})
}

// Liste des couples région/ville pour remplir les menus déroulants.
func prixFuelFiltresHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !IsAdmin(r) && !IsSuperUser(r) {
		respondWithError(w, http.StatusForbidden, "Unauthorized")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	rows, err := db.QueryContext(ctx, `
	SELECT DISTINCT n.Region, ISNULL(n.NormalizedCity, t.Ville) AS Ville
	FROM dbo.Transactions AS t
	LEFT JOIN dbo.CityNormalization AS n ON t.Ville = n.SupplierCity
	WHERE t.Type = 'DIESEL'
	ORDER BY Ville;
	`)
	if err != nil {
		http.Error(w, "query error", http.StatusInternalServerError)
		logger.Info("Query error on prixFuelFiltresHandler: " + err.Error())
		return
	}
	defer rows.Close()

	type rowOut struct {
		Region string `json:"region"`
		Ville  string `json:"ville"`
	}
	out := make([]rowOut, 0, 256)
	for rows.Next() {
		var region, ville sql.NullString
		if err := rows.Scan(&region, &ville); err != nil {
			http.Error(w, "scan error", http.StatusInternalServerError)
			logger.Info("Scan error on prixFuelFiltresHandler: " + err.Error())
			return
		}
		out = append(out, rowOut{Region: region.String, Ville: ville.String})
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "rows error", http.StatusInternalServerError)
		logger.Info("Rows error on prixFuelFiltresHandler: " + err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
