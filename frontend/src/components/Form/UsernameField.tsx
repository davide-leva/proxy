import { useField } from "formik";
import { intl, T } from "src/locale";

export default function UsernameField() {
	const [field, { touched, error }] = useField<string>({
		name: "username",
		validate: (value) =>
			/^[a-zA-Z0-9._-]{0,64}$/.test(value) ? undefined : intl.formatMessage({ id: "error.invalid-username" }),
	});

	return (
		<div className="form-floating mb-3">
			<input
				{...field}
				id="username"
				autoComplete="username"
				autoCapitalize="none"
				className={`form-control ${touched && error ? "is-invalid" : ""}`}
				placeholder={intl.formatMessage({ id: "username-optional" })}
			/>
			<label htmlFor="username">
				<T id="username-optional" />
			</label>
			{touched && error && <div className="invalid-feedback">{error}</div>}
		</div>
	);
}
