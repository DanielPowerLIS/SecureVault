package securevault.server;

import java.io.IOException;
import java.security.PrivateKey;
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
import securevault.server.datos.LlavePublicaRepository;
import securevault.server.datos.OrdenRepository;
import securevault.server.red.ManejadorRegistroLlavePublica;
import securevault.server.red.ManejadorRegistroOrden;
import securevault.server.red.ManejadorDecisionOrden;
import securevault.server.red.ManejadorConsultarOrdenes;
import securevault.server.red.ManejadorConsultarDetalleOrden;
import securevault.server.red.ManejadorCierreSesion;
import securevault.server.red.DespachadorMensajes;
import securevault.server.red.LlavesServidor;
import securevault.server.red.ManejadorInicioSesion;
import securevault.server.red.ManejadorConsultarBitacora;
import securevault.server.red.ManejadorEjecutarAuditoria;
import securevault.server.red.ManejadorProtegido;
import securevault.server.red.ManejadorVerificarCodigoMfa;
import securevault.server.red.ServidorCentral;
import securevault.server.seguridad.ConfiguracionAutenticacion;
import securevault.server.seguridad.ConfiguracionCifradoOrden;
import securevault.server.seguridad.CifradorDatosOrden;
import securevault.server.seguridad.ControlAcceso;
import securevault.server.seguridad.DescifradorAutenticacion;
import securevault.server.seguridad.ServicioAutenticacion;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioMfaCorreo;
import securevault.server.seguridad.ServicioMfaDecision;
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
        final ServicioMfaDecision mfaDecision;
        final DescifradorAutenticacion descifrador;
        final PrivateKey llavePrivada;

        try (ConfiguracionAutenticacion configuracion =
                ConfiguracionAutenticacion.cargarDesdeArchivo()) {

            byte[] llaveToken = configuracion.getLlaveHmacToken();
            byte[] llaveMfa = configuracion.getLlaveHmacMfa();

            try {
                llavePrivada = configuracion.getLlavePrivadaServidor();
                descifrador = new DescifradorAutenticacion(llavePrivada);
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
                mfaDecision = new ServicioMfaDecision(mfaCorreo, llaveMfa);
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

        try (CifradorDatosOrden cifrador =
                ConfiguracionCifradoOrden.cargarCifrador()) {

            LlavePublicaRepository llavesPublicas =
                    new LlavePublicaRepository(conexionBD);
            OrdenRepository ordenes = new OrdenRepository(conexionBD, cifrador);

            ControlAcceso control = new ControlAcceso(tokens, bitacora);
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
                            control,
                            new ManejadorConsultarBitacora(bitacoraRepositorio),
                            Collections.singleton("AUDITOR")));
            despachador.registrar(
                    TipoMensaje.EJECUTAR_AUDITORIA,
                    new ManejadorProtegido(
                            control,
                            new ManejadorEjecutarAuditoria(bitacora),
                            Collections.singleton("AUDITOR")));

            despachador.registrar(
                    TipoMensaje.REGISTRAR_LLAVE_PUBLICA,
                    new ManejadorRegistroLlavePublica(tokens, llavesPublicas, bitacora));
            despachador.registrar(
                    TipoMensaje.REGISTRAR_ORDEN,
                    new ManejadorRegistroOrden(tokens, llavesPublicas, ordenes, bitacora));

            despachador.registrar(
                    TipoMensaje.CONSULTAR_ORDENES_PROPIAS,
                    new ManejadorConsultarOrdenes(tokens, ordenes, bitacora,
                            TipoMensaje.CONSULTAR_ORDENES_PROPIAS));
            despachador.registrar(
                    TipoMensaje.CONSULTAR_ORDENES_PENDIENTES,
                    new ManejadorConsultarOrdenes(tokens, ordenes, bitacora,
                            TipoMensaje.CONSULTAR_ORDENES_PENDIENTES));

            despachador.registrar(
                    TipoMensaje.CONSULTAR_DETALLE_ORDEN,
                    new ManejadorConsultarDetalleOrden(tokens, ordenes, bitacora));

            ManejadorDecisionOrden decisiones = new ManejadorDecisionOrden(
                    tokens, llavesPublicas, ordenes, mfaDecision, descifrador, bitacora);
            despachador.registrar(TipoMensaje.SOLICITAR_MFA_DECISION, decisiones);
            despachador.registrar(TipoMensaje.AUTORIZAR_ORDEN, decisiones);
            despachador.registrar(TipoMensaje.RECHAZAR_ORDEN, decisiones);

            ServidorCentral servidor =
                    new ServidorCentral(PUERTO, despachador,
                            new LlavesServidor(FirmadorHmac.desdeVariablesEntorno(), llavePrivada));

            servidor.iniciar();

        } catch (IOException | RuntimeException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo preparar o ejecutar el servidor central.",
                    excepcion);
        }
    }
}
