package supabase_app

import (
	"fmt"
	"log"

	"github.com/supabase-community/supabase-go"

	"github.com/anan112pcmec/Template/app/helper"
)

func Connect() {
	client, err := supabase.NewClient(helper.Getenvi("URL", "Kosong"), helper.Getenvi("API_KEY", "Kosong"), &supabase.ClientOptions{})
	if err != nil {
		fmt.Println("Failed to initalize the client: ", err)
	}

	fmt.Println(client)

	session, err := client.SignInWithEmailPassword(helper.Getenvi("EMAIL_SUPA", "Kosong"), helper.Getenvi("PASS_SUPA", "Kosong"))
	if err != nil {
		log.Fatal("Sign in failed:", err)
	}

	fmt.Printf("User ID: %s\n", session.User.ID)
	fmt.Printf("Access Token: %s\n", session.AccessToken)

}
