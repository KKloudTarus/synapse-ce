package aws

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
)

func TestInstancePublicAddresses(t *testing.T) {
	const mainInterface = `<networkInterfaceSet><item><privateIpAddress>10.0.0.5</privateIpAddress></item>`
	for name, tc := range map[string]struct {
		instance string
		want     cloudposture.State
	}{
		"main address":                    {`<ipAddress>198.51.100.7</ipAddress>`, cloudposture.StateEnabled},
		"second interface":                {mainInterface + `<item><association><publicIp>198.51.100.8</publicIp></association></item></networkInterfaceSet>`, cloudposture.StateEnabled},
		"secondary private address":       {mainInterface + `<item><privateIpAddressesSet><item><privateIpAddress>10.0.0.6</privateIpAddress><primary>true</primary></item><item><privateIpAddress>10.0.0.7</privateIpAddress><association><publicIp>198.51.100.9</publicIp></association></item></privateIpAddressesSet></item></networkInterfaceSet>`, cloudposture.StateEnabled},
		"carrier address":                 {mainInterface + `<item><association><carrierIp>198.51.100.10</carrierIp></association></item></networkInterfaceSet>`, cloudposture.StateEnabled},
		"main global ipv6":                {`<ipv6Address>2600:1f18:1234:5600::7</ipv6Address>`, cloudposture.StateEnabled},
		"global ipv6 on second interface": {mainInterface + `<item><ipv6AddressesSet><item><ipv6Address>2600:1f18:1234:5600::8</ipv6Address></item></ipv6AddressesSet></item></networkInterfaceSet>`, cloudposture.StateEnabled},
		"delegated global ipv6 prefix":    {mainInterface + `<item><ipv6PrefixSet><item><ipv6Prefix>2600:1f18:1234:5600::/80</ipv6Prefix></item></ipv6PrefixSet></item></networkInterfaceSet>`, cloudposture.StateEnabled},
		"private addresses only":          {`<privateIpAddress>10.0.0.5</privateIpAddress>` + mainInterface + `<item><privateIpAddressesSet><item><privateIpAddress>10.0.0.6</privateIpAddress></item></privateIpAddressesSet><ipv6AddressesSet><item><ipv6Address>fd80:1::1</ipv6Address></item><item><ipv6Address>fe80::1</ipv6Address></item></ipv6AddressesSet><ipv6PrefixSet><item><ipv6Prefix>fd80:1::/80</ipv6Prefix></item></ipv6PrefixSet></item></networkInterfaceSet>`, cloudposture.StateDisabled},
		"customer owned address":          {mainInterface + `<item><association><customerOwnedIp>192.0.2.4</customerOwnedIp></association></item></networkInterfaceSet>`, cloudposture.StateDisabled},
		"no address":                      {``, cloudposture.StateDisabled},
	} {
		t.Run(name, func(t *testing.T) {
			emulator := &bucketEmulator{instances: `<item><instanceId>i-example</instanceId>` + tc.instance + `</item>`}
			inventory, _ := emulator.enumerate(t)
			for _, resource := range inventory.Resources {
				if resource.Kind == asset.KindHost {
					if resource.Public != tc.want || resource.PublicNetwork != cloudposture.StateUnknown {
						t.Errorf("public = %q network = %q, want %q and unknown", resource.Public, resource.PublicNetwork, tc.want)
					}
					return
				}
			}
			t.Fatal("instance was not enumerated")
		})
	}
}
