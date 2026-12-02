# Offline role bindings

`forgeproof.core.routes.resolve_binding` pins task, epoch, release and role to a declared fake route. All four roles have the `haiku` family preference; this label is not an observed model ID, an enabled provider role or a qualified deployment. The resolver accepts only `fake` and `fake-alternate` and performs no network or model operation. An override applies only to its named role. Live routes, role capabilities, route qualification, data grants and dispatch authorization belong to later tasks and remain disabled here.
