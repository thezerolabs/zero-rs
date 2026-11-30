//! The router: which binding gets a request.

use std::fmt;
use std::sync::Arc;

use zr_http::{HttpBinding, HttpRequest};

/// An ordered list of bindings. A request goes to the first one that says it
/// handles it.
///
/// A router is built once and shared by every connection.
#[derive(Clone, Default)]
pub struct Router {
    bindings: Vec<Arc<dyn HttpBinding>>,
}

impl Router {
    /// A router with no bindings, which finds nothing.
    pub fn new() -> Router {
        Router::default()
    }

    /// Adds a binding after those already mounted, and returns the router.
    pub fn mount(mut self, binding: Arc<dyn HttpBinding>) -> Router {
        self.bindings.push(binding);
        self
    }

    /// Adds a binding after those already mounted.
    pub fn add(&mut self, binding: Arc<dyn HttpBinding>) {
        self.bindings.push(binding);
    }

    /// The binding for a request: the first whose `matches` says yes.
    pub fn route(&self, head: &HttpRequest) -> Option<&Arc<dyn HttpBinding>> {
        self.bindings.iter().find(|binding| binding.matches(head))
    }

    /// The number of bindings.
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Whether there are no bindings.
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}

impl fmt::Debug for Router {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Router")
            .field("bindings", &self.bindings.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use zr_gateway::{ConnInfo, Reply};
    use zr_http::{HttpResponse, State, Step, Version};

    use super::*;

    struct Prefix(&'static str, u16);

    impl HttpBinding for Prefix {
        fn matches(&self, head: &HttpRequest) -> bool {
            head.path_str().starts_with(self.0)
        }

        fn start(&self, _request: HttpRequest, _conn: &ConnInfo) -> Step {
            Step::Respond(HttpResponse::new(self.1))
        }

        fn resume(&self, _state: State, _reply: Reply) -> Step {
            Step::Respond(HttpResponse::new(500))
        }
    }

    fn status_for(router: &Router, path: &str) -> Option<u16> {
        let request = HttpRequest::new(Version::H1, "GET", path);
        let binding = router.route(&request)?;
        match binding.start(request, &ConnInfo::memory(1)) {
            Step::Respond(response) => Some(response.status),
            _ => None,
        }
    }

    #[test]
    fn the_first_binding_that_matches_gets_the_request() {
        let mut router = Router::new()
            .mount(Arc::new(Prefix("/a/b", 201)))
            .mount(Arc::new(Prefix("/a", 202)));
        router.add(Arc::new(Prefix("/", 203)));
        assert_eq!(router.len(), 3);
        assert_eq!(status_for(&router, "/a/b/c"), Some(201));
        assert_eq!(status_for(&router, "/a/x"), Some(202));
        assert_eq!(status_for(&router, "/z"), Some(203));
        assert_eq!(format!("{router:?}"), "Router { bindings: 3 }");
    }

    #[test]
    fn nothing_matches_in_an_empty_router() {
        let router = Router::new();
        assert!(router.is_empty());
        assert_eq!(status_for(&router, "/"), None);
        let router = router.mount(Arc::new(Prefix("/only", 200)));
        assert_eq!(status_for(&router, "/other"), None);
    }
}
