package com.aerobox.core.config

import com.aerobox.data.model.ProxyNode

/** Exercise the production outbound builder; an imported tag supplies the node's display name. */
internal fun nodeOutbound(node: ProxyNode) = OutboundConfigBuilder.buildProxyOutbound(node).put("tag", node.name)
