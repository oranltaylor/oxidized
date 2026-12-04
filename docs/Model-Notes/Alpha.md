# Alpha Cordex CXC HP

The `alphacxchp` model downloads the **Export Controller Clone** XML over HTTPS.
It has been developed against CXC HP software v8.31. Other versions and Alpha
controller families need validation. This uses the controller web client's
protocol, not a vendor-guaranteed public API.

## Requirements

- Install the optional `nokogiri` gem in the Oxidized environment.
- Use a local controller account authorized to export configuration. Remote
  RADIUS/TACACS challenge authentication and forced password changes are not
  supported. The model never changes credentials or controller configuration.
- The controller certificate must be trusted by Ruby/OpenSSL. The model always
  verifies TLS, including the hostname, even if global HTTP verification is off.
- Use a resolvable FQDN as the node name, or set `alpha_https_hostname` to the
  certificate's DNS name. The connection uses the node's resolved IP address;
  the hostname is used for SNI and certificate verification.

Example (credentials belong in your protected credential source):

```yaml
models:
  alphacxchp:
    input: http
    vars:
      metadata: false
      alpha_timeout: 60
      output_store_mode: on_significant
      # alpha_https_hostname: controller.example.net
      # http_port: 443
```

`alpha_timeout` bounds individual connect/read/write operations. Oxidized's global
`timelimit` bounds the overall job. Slow TLS or export processing can require
larger limits. Keep `metadata: false` to preserve valid XML output. A timeout, HTTP error, login page or malformed XML fails collection
instead of saving an error response as a successful backup. Redirects are not
followed, and sessions are logged out on success and failure where possible.

## Backup scope and changes

By default the output formats XML with indentation and one element per line for
readable comparisons, preserving element order, field IDs and values. Set
`alpha_pretty_xml: false` to retain the original downloaded bytes. Switching
formatting creates one formatting-only revision. The clone omits the
controller's name, description and location, as described by the export action.
Keep that identity inventory separately. This is not the larger controller
application/firmware backup, and an import/restore was not tested on live plants.

The export's root `DateTime` changes on every download. The model's
`significant_changes` filter ignores only that attribute; set
`output_store_mode: on_significant` to avoid timestamp-only commits. All field values,
including thresholds, remain significant.

Clone XML can contain credentials, community strings and private installation
data. Protect the output repository. With `remove_secret: true`, fields whose IDs
match password, passphrase, community, secret, privatekey or securityname are
redacted. Redacted XML is for comparison, not complete restoration. This filter
cannot guarantee coverage of new secret field names in future firmware.

Testing uses mocked HTTP responses and fabricated XML, not generated SSH
simulation YAML. The model does not use SSH. Live export testing must not publish
real XML, credentials, session headers or vendor JavaScript assets.
