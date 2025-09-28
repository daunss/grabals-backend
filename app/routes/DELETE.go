package routes_action

import (
	"encoding/json"
	"fmt"
	"net/http"
)

func DeleteHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fmt.Println("DeleteHandler dijalankan...")

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "Halo dari Delete handler",
		})
	}
}
