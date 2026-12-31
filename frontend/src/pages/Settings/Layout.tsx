import { useState } from "react";
import { T } from "src/locale";
import DefaultSite from "./DefaultSite";
import OidcSettings from "./OidcSettings";

export default function Layout() {
	const [section, setSection] = useState("settings.default-site");
	// Taken from https://preview.tabler.io/settings.html
	// Refer to that when updating this content

	return (
		<div className="card mt-4">
			<div className="card-status-top bg-teal" />
			<div className="card-table">
				<div className="card-header">
					<div className="row w-full">
						<h2 className="mt-1 mb-0">
							<T id="settings" />
						</h2>
					</div>
				</div>
				<div className="row g-0">
					<div className="col-12 col-md-3 border-end">
						<div className="card-body mt-0 pt-0">
							<div className="list-group list-group-transparent">
								{["settings.default-site", "oidc.title"].map((id) => (
									<button
										type="button"
										key={id}
										className={`list-group-item list-group-item-action ${section === id ? "active" : ""}`}
										onClick={() => setSection(id)}
									>
										<T id={id} />
									</button>
								))}
							</div>
						</div>
					</div>
					<div className="col-12 col-md-9 d-flex flex-column">
						{section === "oidc.title" ? <OidcSettings /> : <DefaultSite />}
					</div>
				</div>
			</div>
		</div>
	);
}
