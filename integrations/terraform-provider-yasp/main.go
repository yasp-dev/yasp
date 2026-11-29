// Command terraform-provider-yasp is the Terraform/OpenTofu provider for yasp.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/Akshit-WTF/yasp/integrations/terraform-provider-yasp/internal/provider"
)

var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run with support for debuggers like delve")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/akshit-wtf/yasp",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
