//! SAML 2.0 sign-in (the `saml` build feature): yasp is the service provider, the identity
//! provider is described by its metadata. Requests go out by HTTP-Redirect; responses come
//! back by HTTP-POST to `/saml/acs` and must be signed (RSA or ECDSA with SHA-256 or better,
//! verified with libxmlsec1). The issuer, audience, recipient, validity window and
//! `InResponseTo` are checked; the pending request travels in an encrypted `RelayState`,
//! since the IdP's cross-site POST doesn't carry yasp's cookies.

use super::RoleMapping;

/// SAML settings.
#[derive(Clone, Debug)]
pub struct SamlSettings {
    /// The identity provider's metadata (XML).
    pub idp_metadata_xml: String,
    /// Role mapping; its `claim` is the attribute holding groups.
    pub roles: RoleMapping,
    /// Attribute holding the email (default: common email attributes, then an email NameID).
    pub email_attribute: Option<String>,
    /// Attribute holding the display name.
    pub name_attribute: Option<String>,
}

/// A verified SAML sign-in.
#[derive(Clone, Debug)]
pub(crate) struct Verified {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub groups: Vec<String>,
}

/// Common attribute names for an email address.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
const EMAIL_ATTRS: &[&str] = &[
    "email",
    "mail",
    "emailaddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
];
/// Common attribute names for a display name.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
const NAME_ATTRS: &[&str] = &[
    "name",
    "displayname",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "urn:oid:2.16.840.1.113730.3.1.241",
];

#[cfg(feature = "saml")]
mod imp {
    use samael::metadata::{EntityDescriptor, HTTP_REDIRECT_BINDING};
    use samael::service_provider::{ServiceProvider, ServiceProviderBuilder};

    use super::{EMAIL_ATTRS, NAME_ATTRS, SamlSettings, Verified};
    use crate::auth::RoleMapping;

    pub(crate) struct Saml {
        sp: ServiceProvider,
        sso_url: String,
        idp_entity_id: String,
        pub(crate) roles: RoleMapping,
        email_attribute: Option<String>,
        name_attribute: Option<String>,
    }

    impl Saml {
        pub(crate) fn new(base_url: &str, s: SamlSettings) -> Result<Self, String> {
            let idp: EntityDescriptor = s
                .idp_metadata_xml
                .parse()
                .map_err(|e| format!("the IdP metadata isn't valid SAML metadata: {e}"))?;
            let idp_entity_id = idp
                .entity_id
                .clone()
                .ok_or("the IdP metadata has no entityID")?;
            let base = base_url.trim_end_matches('/');
            use samael::crypto::AllowedSignatureAlgorithm as A;
            let sp = ServiceProviderBuilder::default()
                .entity_id(format!("{base}/saml/metadata"))
                .metadata_url(format!("{base}/saml/metadata"))
                .acs_url(format!("{base}/saml/acs"))
                .idp_metadata(idp)
                .allowed_signature_algorithms(vec![
                    A::RsaSha256,
                    A::RsaSha384,
                    A::RsaSha512,
                    A::EcdsaSha256,
                    A::EcdsaSha384,
                    A::EcdsaSha512,
                ])
                .build()
                .map_err(|e| format!("setting up SAML: {e}"))?;
            // without signing certificates the library would accept unsigned responses
            match sp.idp_signing_certs() {
                Ok(Some(c)) if !c.is_empty() => {}
                _ => return Err("the IdP metadata has no signing certificate".into()),
            }
            let sso_url = sp.sso_binding_location(HTTP_REDIRECT_BINDING).ok_or(
                "the IdP metadata has no single sign-on address for the HTTP-Redirect binding",
            )?;
            Ok(Self {
                sp,
                sso_url,
                idp_entity_id,
                roles: s.roles,
                email_attribute: s.email_attribute,
                name_attribute: s.name_attribute,
            })
        }

        pub(crate) fn issuer(&self) -> &str {
            &self.idp_entity_id
        }

        /// The service provider's metadata, for registering yasp at the IdP.
        pub(crate) fn metadata_xml(&self) -> Result<String, String> {
            let m = self.sp.metadata().map_err(|e| e.to_string())?;
            samael::traits::ToXml::to_string(&m).map_err(|e| e.to_string())
        }

        /// The IdP address to send the browser to, and the request's id.
        pub(crate) fn begin(&self, relay_state: &str) -> Result<(String, String), String> {
            let req = self
                .sp
                .make_authentication_request(&self.sso_url)
                .map_err(|e| e.to_string())?;
            let url = req
                .redirect(relay_state)
                .map_err(|e| e.to_string())?
                .ok_or("no single sign-on address")?;
            Ok((url.to_string(), req.id))
        }

        /// Verifies a `SAMLResponse` answering request `request_id`.
        pub(crate) fn finish(
            &self,
            saml_response: &str,
            request_id: &str,
        ) -> Result<Verified, String> {
            let assertion = self
                .sp
                .parse_base64_response(saml_response, Some(&[request_id]))
                .map_err(|e| e.to_string())?;
            // an assertion must name yasp as its audience
            let audience_ok = assertion
                .conditions
                .as_ref()
                .and_then(|c| c.audience_restrictions.as_ref())
                .is_some_and(|r| !r.is_empty());
            if !audience_ok {
                return Err("the assertion has no audience restriction".into());
            }
            let name_id = assertion
                .subject
                .as_ref()
                .and_then(|s| s.name_id.as_ref())
                .ok_or("the assertion names no subject")?;
            let subject = name_id.value.clone();
            let mut attrs: Vec<(String, Vec<String>)> = Vec::new();
            for st in assertion.attribute_statements.iter().flatten() {
                for a in &st.attributes {
                    let key = a
                        .name
                        .clone()
                        .or_else(|| a.friendly_name.clone())
                        .unwrap_or_default();
                    let values = a.values.iter().filter_map(|v| v.value.clone()).collect();
                    attrs.push((key, values));
                }
            }
            let find = |wanted: &[&str]| {
                attrs
                    .iter()
                    .find(|(k, _)| wanted.iter().any(|w| k.eq_ignore_ascii_case(w)))
                    .and_then(|(_, v)| v.first().cloned())
            };
            let email = match &self.email_attribute {
                Some(a) => find(&[a.as_str()]),
                None => find(EMAIL_ATTRS).or_else(|| {
                    let is_email = name_id
                        .format
                        .as_deref()
                        .is_some_and(|f| f.ends_with(":emailAddress"));
                    is_email.then(|| subject.clone())
                }),
            };
            let name = match &self.name_attribute {
                Some(a) => find(&[a.as_str()]),
                None => find(NAME_ATTRS),
            };
            let groups = attrs
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(&self.roles.claim))
                .flat_map(|(_, v)| v.clone())
                .collect();
            Ok(Verified {
                issuer: self.idp_entity_id.clone(),
                subject,
                email,
                name,
                groups,
            })
        }
    }
}

#[cfg(not(feature = "saml"))]
mod imp {
    use super::{SamlSettings, Verified};
    use crate::auth::RoleMapping;

    /// Stand-in for builds without the `saml` feature: it can't be constructed.
    pub(crate) struct Saml {
        pub(crate) roles: RoleMapping,
        never: std::convert::Infallible,
    }

    impl Saml {
        pub(crate) fn new(_base_url: &str, _s: SamlSettings) -> Result<Self, String> {
            Err("this build of yasp has no SAML support; build it with `--features saml`".into())
        }
        pub(crate) fn issuer(&self) -> &str {
            match self.never {}
        }
        pub(crate) fn metadata_xml(&self) -> Result<String, String> {
            match self.never {}
        }
        pub(crate) fn begin(&self, _relay_state: &str) -> Result<(String, String), String> {
            match self.never {}
        }
        pub(crate) fn finish(&self, _r: &str, _id: &str) -> Result<Verified, String> {
            match self.never {}
        }
    }
}

pub(crate) use imp::Saml;

/// The SAML library, for tests that play the identity provider.
#[cfg(feature = "saml")]
#[doc(hidden)]
pub use samael;
