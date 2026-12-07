package securevault.server;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Collections;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.FirmadorHmac;
import securevault.server.datos.ConexionBD;
import securevault.server.datos.BitacoraRepository;
import securevault.server.datos.TokenRevocadoRepository;
import securevault.server.datos.UsuarioRepository;
import securevault.server.red.ManejadorCierreSesion;
import securevault.server.red.DespachadorMensajes;
import securevault.server.red.ManejadorInicioSesion;
import securevault.server.red.ManejadorConsultarBitacora;
import securevault.server.red.ManejadorEjecutarAuditoria;
import securevault.server.red.ManejadorProtegido;
import securevault.server.red.ManejadorVerificarCodigoMfa;
import securevault.server.red.ServidorCentral;
import securevault.server.seguridad.ConfiguracionAutenticacion;
import securevault.server.seguridad.DescifradorAutenticacion;
import securevault.server.seguridad.ServicioAutenticacion;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioMfaCorreo;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.VerificadorContrasena;
import securevault.comun.protocolo.TipoMensaje;

public class SecureVaultServidor {

    public static final int PUERTO = 5050;

    private static final Logger REGISTRO =
            Logger.getLogger(SecureVaultServidor.class.getName());

    public static void main(String[] args) {
        final ConexionBD conexionBD;

        try {
            conexionBD = ConexionBD.cargarDesdeArchivo();
        } catch (IOException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo cargar la configuración JDBC.",
                    excepcion);
            return;
        }

        try (Connection conexion = conexionBD.abrir()) {
            if (!conexion.isValid(3)) {
                throw new SQLException("La conexión JDBC no es válida.");
            }
        } catch (SQLException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo conectar a MySQL.",
                    excepcion);
            return;
        }

        UsuarioRepository usuarios =
                new UsuarioRepository(conexionBD);

        TokenRevocadoRepository tokensRevocados =
                new TokenRevocadoRepository(conexionBD);
        BitacoraRepository bitacoraRepositorio =
                new BitacoraRepository(conexionBD);
        ServicioBitacora bitacora =
                new ServicioBitacora(bitacoraRepositorio);

        final ServicioTokenHmac tokens;
        final ServicioAutenticacion autenticacion;
        final ServicioMfaCorreo mfaCorreo;
        final DescifradorAutenticacion descifrador;

        try (ConfiguracionAutenticacion configuracion =
                ConfiguracionAutenticacion.cargarDesdeArchivo()) {

            byte[] llaveToken = configuracion.getLlaveHmacToken();
            byte[] llaveMfa = configuracion.getLlaveHmacMfa();

            try {
                descifrador = new DescifradorAutenticacion(
                        configuracion.getLlavePrivadaServidor());
                tokens = new ServicioTokenHmac(
                        llaveToken,
                        configuracion.getDuracionTokenMs(),
                        tokensRevocados);
                autenticacion = new ServicioAutenticacion(
                        usuarios, new VerificadorContrasena());
                mfaCorreo = new ServicioMfaCorreo(
                        usuarios,
                        configuracion.getPropiedadesCorreo(),
                        llaveMfa);
            } finally {
                java.util.Arrays.fill(llaveToken, (byte) 0);
                java.util.Arrays.fill(llaveMfa, (byte) 0);
            }
        } catch (IOException | RuntimeException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo preparar la autenticación del servidor.",
                    excepcion);
            return;
        }

        DespachadorMensajes despachador = new DespachadorMensajes();
        despachador.registrar(
                TipoMensaje.INICIAR_SESION,
                new ManejadorInicioSesion(
                        autenticacion, mfaCorreo, descifrador, bitacora));
        despachador.registrar(
                TipoMensaje.VERIFICAR_CODIGO_MFA,
                new ManejadorVerificarCodigoMfa(
                        mfaCorreo, tokens, descifrador, bitacora));
        despachador.registrar(
                TipoMensaje.CERRAR_SESION,
                new ManejadorCierreSesion(tokens, bitacora));
        despachador.registrar(
                TipoMensaje.CONSULTAR_BITACORA,
                new ManejadorProtegido(
                        tokens,
                        new ManejadorConsultarBitacora(bitacoraRepositorio),
                        Collections.singleton("AUDITOR")));
        despachador.registrar(
                TipoMensaje.EJECUTAR_AUDITORIA,
                new ManejadorProtegido(
                        tokens,
                        new ManejadorEjecutarAuditoria(bitacora),
                        Collections.singleton("AUDITOR")));

        ServidorCentral servidor =
                new ServidorCentral(PUERTO, despachador, FirmadorHmac.desdeVariablesEntorno());

        try {
            servidor.iniciar();
        } catch (IOException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "El servidor central no pudo abrir el puerto "
                    + "o dejó de aceptar conexiones.",
                    excepcion);
        }
    }
}
