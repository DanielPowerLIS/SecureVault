/**
 *
 * @author daniel
 */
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
import securevault.server.datos.repository.BitacoraRepository;
import securevault.server.datos.repository.TokenRevocadoRepository;
import securevault.server.datos.repository.UsuarioRepository;
import securevault.server.datos.repository.OrdenRepository;
import securevault.server.red.ManejadorRegistroLlavePublica;
import securevault.server.red.ManejadorRegistroOrden;
import securevault.server.red.ManejadorDecisionOrden;
import securevault.server.red.ManejadorConsultaOrdenes;
import securevault.server.red.ManejadorSesion;
import securevault.server.red.DespachadorMensajes;
import securevault.server.red.LlavesServidor;
import securevault.server.red.ManejadorAuditoria;
import securevault.server.red.ManejadorProtegido;
import securevault.server.red.ManejadorMensaje;
import securevault.server.red.ServidorCentral;
import securevault.server.seguridad.ConfiguracionSeguridadServidor;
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

        try (ConfiguracionSeguridadServidor configuracion =
                ConfiguracionSeguridadServidor.cargarDesdeArchivo()) {
            byte[] llaveToken = configuracion.getLlaveHmacToken();
            byte[] llaveMfa = configuracion.getLlaveHmacMfa();
            try {
                PrivateKey llavePrivada = configuracion.getLlavePrivadaServidor();
                ServicioTokenHmac tokens = new ServicioTokenHmac(
                        llaveToken, configuracion.getDuracionTokenMs(),
                        tokensRevocados);
                ServicioAutenticacion autenticacion = new ServicioAutenticacion(
                        usuarios, new VerificadorContrasena());
                ServicioMfaCorreo mfaCorreo = new ServicioMfaCorreo(
                        usuarios, configuracion.getPropiedadesCorreo(), llaveMfa);
                ServicioMfaDecision mfaDecision =
                        new ServicioMfaDecision(mfaCorreo, llaveMfa);
                DescifradorAutenticacion descifrador =
                        new DescifradorAutenticacion(llavePrivada);
                OrdenRepository ordenes = new OrdenRepository(
                        conexionBD, configuracion.getCifradorDatosOrden());

                DespachadorMensajes despachador = new DespachadorMensajes();
                ManejadorSesion sesiones = new ManejadorSesion(
                        autenticacion, mfaCorreo, tokens, descifrador, bitacora);
                despachador.registrar(TipoMensaje.INICIAR_SESION, sesiones);
                despachador.registrar(TipoMensaje.VERIFICAR_CODIGO_MFA, sesiones);
                despachador.registrar(TipoMensaje.CERRAR_SESION, sesiones);

                ManejadorMensaje auditoriaProtegida = new ManejadorProtegido(
                        tokens,
                        bitacora,
                        new ManejadorAuditoria(bitacoraRepositorio, bitacora, usuarios),
                        Collections.singleton("AUDITOR"));
                despachador.registrar(
                        TipoMensaje.CONSULTAR_BITACORA, auditoriaProtegida);
                despachador.registrar(
                        TipoMensaje.EJECUTAR_AUDITORIA, auditoriaProtegida);

                despachador.registrar(
                        TipoMensaje.REGISTRAR_LLAVE_PUBLICA,
                        new ManejadorRegistroLlavePublica(tokens, usuarios, bitacora));
                despachador.registrar(
                        TipoMensaje.REGISTRAR_ORDEN,
                        new ManejadorRegistroOrden(tokens, usuarios, ordenes, bitacora));

                ManejadorConsultaOrdenes consultasOrdenes =
                        new ManejadorConsultaOrdenes(tokens, ordenes, bitacora);
                despachador.registrar(
                        TipoMensaje.CONSULTAR_ORDENES_PROPIAS, consultasOrdenes);
                despachador.registrar(
                        TipoMensaje.CONSULTAR_ORDENES_PENDIENTES, consultasOrdenes);
                despachador.registrar(
                        TipoMensaje.CONSULTAR_DETALLE_ORDEN, consultasOrdenes);

                ManejadorDecisionOrden decisiones = new ManejadorDecisionOrden(
                        tokens, usuarios, ordenes, mfaDecision, descifrador, bitacora);
                despachador.registrar(TipoMensaje.SOLICITAR_MFA_DECISION, decisiones);
                despachador.registrar(TipoMensaje.AUTORIZAR_ORDEN, decisiones);
                despachador.registrar(TipoMensaje.RECHAZAR_ORDEN, decisiones);

                ServidorCentral servidor =
                        new ServidorCentral(PUERTO, despachador,
                                new LlavesServidor(
                                        FirmadorHmac.desdeVariablesEntorno(),
                                        llavePrivada));

                servidor.iniciar();
            } finally {
                java.util.Arrays.fill(llaveToken, (byte) 0);
                java.util.Arrays.fill(llaveMfa, (byte) 0);
            }
        } catch (IOException | RuntimeException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo preparar o ejecutar el servidor central.",
                    excepcion);
        }
    }
}
