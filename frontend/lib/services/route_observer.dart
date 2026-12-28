import 'package:flutter/material.dart';

// Tells screens when the user comes back to them (RouteAware.didPopNext),
// whatever path led away: e.g. Upload is replaced by Rule Review, so the
// dashboard can't rely on awaiting the Upload push.
final RouteObserver<ModalRoute<void>> routeObserver = RouteObserver<ModalRoute<void>>();
