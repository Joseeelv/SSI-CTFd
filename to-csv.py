import sys

import pandas as pd


def convert_to_ctfd_format(input_csv: str, output_csv: str):
    df = pd.read_csv(input_csv, encoding="utf-8-sig")

    df.columns = (
        df.columns.astype(str).str.replace("\ufeff", "", regex=False).str.strip()
    )

    required_input_cols = ["Nombre", "Número de ID", "Dirección de correo", "Grupos"]
    missing = [col for col in required_input_cols if col not in df.columns]

    if missing:
        print("Columnas encontradas:", df.columns.tolist())
        raise ValueError(
            f"El CSV de origen no tiene las columnas requeridas: {missing}"
        )

    # 1. Mapeo de usuario
    df["name"] = df["Nombre"].astype(str).str.strip().str.lower()
    df["email"] = df["Dirección de correo"].astype(str).str.strip()

    # 2. Contraseña (Valor por defecto, ya que el origen no la incluye)
    df["password"] = "password123"

    # 3. Mapeo de campos de equipo desde 'Grupos'
    team_cols = df["Grupos"].astype(str).str.split(",", expand=True)
    df["team_name"] = team_cols[0].fillna("").astype(str).str.strip()
    # CTFd exige email y password de equipo no vacios: sin ellos el import
    # crea los usuarios pero descarta el equipo ("Field may not be null").
    team_order = {name: i for i, name in enumerate(df["team_name"].unique(), 1)}
    df["team_email"] = df["team_name"].map(
        lambda name: f"equipo-{team_order[name]}@example.com"
    )
    df["team_password"] = "password123"
    # La primera persona de cada equipo es la capitana; las demás no.
    df["team_captain"] = (~df["team_name"].duplicated()).map(
        {True: "TRUE", False: "FALSE"}
    )

    # 4. campus_id mapeado desde Número de ID
    df["campus_id"] = df["Número de ID"].astype(str).str.strip()

    # Limpieza de valores vacíos
    df.replace("", pd.NA, inplace=True)

    final_columns = [
        "name",
        "email",
        "password",
        "team_name",
        "team_email",
        "team_password",
        "team_captain",
        "campus_id",
    ]
    final_df = df[final_columns]

    # Exportar
    final_df.to_csv(output_csv, index=False)
    print(f"Conversión completada. Archivo generado en: {output_csv}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Uso: python convert_ctfd.py <input_source.csv> <output_ctfd.csv>")
        sys.exit(1)

    convert_to_ctfd_format(sys.argv[1], sys.argv[2])
