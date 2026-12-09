package securevault.server.pruebas;

import java.io.IOException;
import java.io.Writer;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.firma.ContenidoFirmableOrden;
import securevault.server.datos.BitacoraRepository;
import securevault.server.datos.ConexionBD;
import securevault.server.datos.LlavePublicaRepository;
import securevault.server.datos.OrdenRepository;
import securevault.server.seguridad.CifradorDatosOrden;
import securevault.server.seguridad.ConfiguracionCifradoOrden;
import securevault.server.seguridad.ResultadoAuditoriaBitacora;
import securevault.server.seguridad.ServicioBitacora;

/**
 * Prueba manual con MySQL real, sin iniciar el servidor ni usar login/MFA.
 * Utiliza cuentas de prueba existentes y cancela la transacción al terminar.
 * La pública del operador se sustituye solo dentro de esa transacción y se
 * comprueba su restauración después del ROLLBACK. No crea ni elimina usuarios.
 * Los roles del protocolo se prueban aparte; esta clase verifica almacenamiento.
 * Los contadores AUTO_INCREMENT pueden avanzar aunque se haga ROLLBACK.
 */
public final class PruebaPersistenciaOrdenesMySQL {

    private static int pruebasCorrectas;

    public static void main(String[] args) throws Exception {
        if (args.length > 2) throw new IllegalArgumentException("Admite como máximo dos nombres de usuarios de prueba.");
        String nombreOperador = args.length > 0 ? args[0] : "operador_prueba_1";
        String nombreOtroUsuario = args.length > 1 ? args[1] : "operador_prueba_2";
        ConexionBD configuracionReal = ConexionBD.cargarDesdeArchivo();
        try (Connection conexion = configuracionReal.abrir();
             CifradorDatosOrden cifrador = ConfiguracionCifradoOrden.cargarCifrador()) {

            validarTablas(conexion);
            comprobar("Conexión a securevault y tablas InnoDB comprobadas", true);
            conexion.setAutoCommit(false);

            long operador = 0;
            long otroUsuario = 0;
            long numeroFolio = 0;
            long eventoPrueba = 0;
            byte[] publicaOriginal = null;
            byte[] firma = null;
            try (PuenteTransaccion puente = new PuenteTransaccion(conexion)) {
                try {
                    KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
                    generador.initialize(2048);
                    KeyPair llaves = generador.generateKeyPair();
                    UsuarioPrueba datosOperador = buscarUsuarioPrueba(conexion, nombreOperador, true);
                    UsuarioPrueba datosOtroUsuario = buscarUsuarioPrueba(conexion, nombreOtroUsuario, false);
                    operador = datosOperador.identificador;
                    otroUsuario = datosOtroUsuario.identificador;
                    publicaOriginal = datosOperador.publicaOriginal;
                    comprobar("Dos cuentas de prueba existentes seleccionadas",
                            operador > 0 && otroUsuario > 0 && operador != otroUsuario);
                    if (publicaOriginal != null) {
                        try (PreparedStatement actualizacion = conexion.prepareStatement(
                                "UPDATE usuarios SET llave_publica_rsa = NULL WHERE usuario_id = ?")) {
                            actualizacion.setQueryTimeout(30);
                            actualizacion.setLong(1, operador);
                            if (actualizacion.executeUpdate() != 1)
                                throw new SQLException("No se pudo preparar la pública de la cuenta de prueba.");
                        }
                    }

                    ConexionBD conexionPrueba = puente.crearConfiguracion();
                    LlavePublicaRepository llavesPublicas = new LlavePublicaRepository(conexionPrueba);
                    byte[] publica = llaves.getPublic().getEncoded();
                    comprobar("Pública temporal registrada",
                            llavesPublicas.registrarSiNoExiste(operador, publica));
                    comprobar("Pública recuperada desde MySQL",
                            Arrays.equals(publica, llavesPublicas.buscarPorUsuarioId(operador).get()));
                    comprobar("La pública existente no se reemplaza",
                            !llavesPublicas.registrarSiNoExiste(operador,
                                    generador.generateKeyPair().getPublic().getEncoded())
                            && Arrays.equals(publica, llavesPublicas.buscarPorUsuarioId(operador).get()));

                    UsuarioId solicitanteId = new UsuarioId(operador);
                    Monto monto = new Monto("9999999999999.99");
                    Beneficiario beneficiario = new Beneficiario(repetir("\uD83D\uDE80", 160));
                    Descripcion descripcion = new Descripcion(repetir("\uD83D\uDE80", 1000));
                    DocumentoRespaldo documento = new DocumentoRespaldo(
                            repetir("\uD83D\uDE80", 255), "application/" + repetir("a", 88),
                            repetir("Documento ficticio. ", 200).getBytes(StandardCharsets.UTF_8));
                    byte[] contenidoFirmable = ContenidoFirmableOrden.paraRegistro(
                            solicitanteId, monto, beneficiario, descripcion, documento);
                    try {
                        Signature firmador = Signature.getInstance("SHA256withRSA");
                        firmador.initSign(llaves.getPrivate());
                        firmador.update(contenidoFirmable);
                        firma = firmador.sign();
                    } finally {
                        Arrays.fill(contenidoFirmable, (byte) 0);
                    }

                    OrdenRepository ordenes = new OrdenRepository(conexionPrueba, cifrador);
                    Folio folio = ordenes.registrar(solicitanteId, monto, beneficiario,
                            descripcion, Collections.singletonList(documento), firma);
                    numeroFolio = folio.getNumeroFolio();
                    comprobar("Orden y documento insertados dentro de la transacción de prueba",
                            numeroFolio > 0 && puente.commitsInterceptados == 1
                            && !conexion.getAutoCommit());

                    List<ResumenOrden> propias = ordenes.consultarPropias(
                            solicitanteId, numeroFolio - 1, 1);
                    comprobar("Consulta de órdenes propias con datos descifrados",
                            propias.size() == 1 && propias.get(0).getFolio().getNumeroFolio() == numeroFolio
                            && propias.get(0).getMonto().toString().equals(monto.toString())
                            && propias.get(0).getBeneficiario().toString().equals(beneficiario.toString())
                            && propias.get(0).getDescripcion().toString().equals(descripcion.toString()));
                    List<ResumenOrden> pendientes = ordenes.consultarPendientes(
                            new UsuarioId(otroUsuario), numeroFolio - 1, 1);
                    comprobar("Consulta de pendientes para otro usuario",
                            pendientes.size() == 1 && pendientes.get(0).getFolio().getNumeroFolio() == numeroFolio);

                    DetalleOrden detalle = ordenes.buscarDetallePropio(solicitanteId, folio).get();
                    DocumentoRespaldo documentoRecuperado = detalle.getDocumentos().get(0);
                    comprobar("Documento recuperado, hash y firma verificados",
                            detalle.getDocumentos().size() == 1
                            && Arrays.equals(documento.getContenidoArchivo(), documentoRecuperado.getContenidoArchivo())
                            && Arrays.equals(documento.getHashArchivo(), documentoRecuperado.getHashArchivo())
                            && Arrays.equals(firma, detalle.getFirmaSolicitante()));
                    comprobar("Filtro del detalle pendiente permite otra identidad",
                            ordenes.buscarDetallePendiente(new UsuarioId(otroUsuario), folio).isPresent());
                    comprobar("Detalle propio de otro usuario rechazado",
                            !ordenes.buscarDetallePropio(new UsuarioId(otroUsuario), folio).isPresent());
                    comprobar("Pendiente del propio solicitante rechazado",
                            !ordenes.buscarDetallePendiente(solicitanteId, folio).isPresent());
                    comprobarTamanoCifrado(conexion, numeroFolio, documento.getTamanoBytes());

                    byte[] firmaAlterada = firma.clone();
                    firmaAlterada[0] ^= 1;
                    actualizarFirma(conexion, numeroFolio, firmaAlterada);
                    boolean rechazada = false;
                    try {
                        ordenes.buscarDetallePropio(solicitanteId, folio);
                    } catch (ExcepcionCifrado esperada) {
                        rechazada = true;
                    } finally {
                        actualizarFirma(conexion, numeroFolio, firma);
                        Arrays.fill(firmaAlterada, (byte) 0);
                    }
                    comprobar("Firma alterada directamente en MySQL rechazada", rechazada);

                    ServicioBitacora bitacora = new ServicioBitacora(
                            new BitacoraRepository(conexionPrueba));
                    String marcaEvento = "Prueba MySQL transitoria " + UUID.randomUUID();
                    bitacora.registrarEvento(operador, "REGISTRAR_ORDEN", "EXITOSO",
                            marcaEvento, System.currentTimeMillis());
                    eventoPrueba = buscarEventoPrueba(conexion, operador, marcaEvento);
                    comprobar("Evento temporal de bitácora insertado",
                            eventoPrueba > 0);
                    int eventosTemporales = 0;
                    boolean eventoVerificado = true;
                    for (ResultadoAuditoriaBitacora resultado : bitacora.verificarCadena()) {
                        if (resultado.getEventoId() == eventoPrueba) {
                            eventosTemporales++;
                            eventoVerificado &= resultado.isVerificado();
                        }
                    }
                    comprobar("Evento temporal de bitácora verificado",
                            eventosTemporales == 1 && eventoVerificado);
                } finally {
                    if (firma != null) Arrays.fill(firma, (byte) 0);
                    conexion.rollback();
                    System.out.println("ROLLBACK ejecutado: transacción de prueba cancelada.");
                }
            }

            comprobar("Usuarios existentes conservados tras ROLLBACK",
                    contar(conexion, "SELECT COUNT(*) FROM usuarios WHERE usuario_id IN (?, ?)",
                            operador, otroUsuario) == 2);
            UsuarioPrueba operadorRestaurado = buscarUsuarioPrueba(conexion, nombreOperador, true);
            comprobar("Pública original del operador restaurada tras ROLLBACK",
                    Arrays.equals(publicaOriginal, operadorRestaurado.publicaOriginal));
            comprobar("Orden temporal eliminada mediante ROLLBACK",
                    contar(conexion, "SELECT COUNT(*) FROM ordenes WHERE orden_id = ?", numeroFolio) == 0);
            comprobar("Documento temporal eliminado mediante ROLLBACK",
                    contar(conexion, "SELECT COUNT(*) FROM orden_documentos WHERE orden_id = ?", numeroFolio) == 0);
            comprobar("Evento temporal de bitácora eliminado mediante ROLLBACK",
                    contar(conexion, "SELECT COUNT(*) FROM bitacora_seguridad WHERE evento_id = ?", eventoPrueba) == 0);
            System.out.println("PRUEBA MYSQL COMPLETADA CORRECTAMENTE: "
                    + pruebasCorrectas + " comprobaciones.");
        }
    }

    private static void validarTablas(Connection conexion) throws SQLException {
        if (!"securevault".equals(conexion.getCatalog())) {
            throw new SQLException("La conexión debe apuntar a la base securevault.");
        }
        Set<String> encontradas = new HashSet<>();
        String sql = "SELECT table_name, engine FROM information_schema.tables "
                + "WHERE table_schema = DATABASE() "
                + "AND table_name IN ('usuarios', 'ordenes', 'orden_documentos', 'bitacora_seguridad')";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setQueryTimeout(30);
            try (ResultSet resultado = consulta.executeQuery()) {
                while (resultado.next()) {
                    if (!"InnoDB".equalsIgnoreCase(resultado.getString("engine"))) {
                        throw new SQLException("Las cuatro tablas deben usar InnoDB para esta prueba.");
                    }
                    encontradas.add(resultado.getString("table_name"));
                }
            }
        }
        if (encontradas.size() != 4) throw new SQLException("Faltan tablas de la prueba.");
    }

    private static UsuarioPrueba buscarUsuarioPrueba(
            Connection conexion, String nombre, boolean exigirOperador) throws SQLException {
        if (nombre == null || !(nombre.startsWith("operador_prueba_")
                || nombre.startsWith("autorizador_prueba_"))) {
            throw new IllegalArgumentException("Esta prueba solo admite cuentas con prefijo operador_prueba_ o autorizador_prueba_.");
        }
        String sql = "SELECT u.usuario_id, r.codigo, u.llave_publica_rsa FROM usuarios u "
                + "JOIN roles r ON r.rol_id = u.rol_id WHERE u.nombre_usuario = ? AND u.activo = 1";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setQueryTimeout(30);
            consulta.setString(1, nombre);
            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) throw new SQLException("No existe o está inactiva la cuenta de prueba " + nombre);
                if (exigirOperador && !"OPERADOR".equals(resultado.getString("codigo")))
                    throw new SQLException("La primera cuenta de prueba debe tener rol OPERADOR.");
                long identificador = resultado.getLong("usuario_id");
                if (identificador <= 0) throw new SQLException("El identificador de la cuenta de prueba no es válido.");
                return new UsuarioPrueba(identificador, resultado.getBytes("llave_publica_rsa"));
            }
        }
    }

    private static long buscarEventoPrueba(Connection conexion, long usuario, String marca) throws SQLException {
        String sql = "SELECT evento_id FROM bitacora_seguridad WHERE usuario_id = ? AND detalle = ?";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setQueryTimeout(30);
            consulta.setLong(1, usuario);
            consulta.setString(2, marca);
            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) throw new SQLException("No se encontró el evento temporal de bitácora.");
                long identificador = resultado.getLong(1);
                if (identificador <= 0 || resultado.next()) throw new SQLException("El evento temporal no es único.");
                return identificador;
            }
        }
    }

    private static final class UsuarioPrueba {
        final long identificador;
        final byte[] publicaOriginal;
        UsuarioPrueba(long identificador, byte[] publicaOriginal) {
            this.identificador = identificador;
            this.publicaOriginal = publicaOriginal;
        }
    }

    private static void comprobarTamanoCifrado(Connection conexion, long folio, int tamanoDocumento)
            throws SQLException {
        String sql = "SELECT OCTET_LENGTH(o.monto_cifrado), OCTET_LENGTH(o.beneficiario_cifrado), "
                + "OCTET_LENGTH(o.descripcion_cifrada), OCTET_LENGTH(d.nombre_archivo_cifrado), "
                + "OCTET_LENGTH(d.tipo_mime_cifrado), OCTET_LENGTH(d.contenido_cifrado) "
                + "FROM ordenes o JOIN orden_documentos d ON d.orden_id = o.orden_id WHERE o.orden_id = ?";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setQueryTimeout(30);
            consulta.setLong(1, folio);
            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) throw new SQLException("No se encontraron los campos cifrados.");
                comprobar("Tamaños máximos de texto y formato cifrado compatibles con MySQL",
                        resultado.getInt(1) == 44 && resultado.getInt(2) == 668
                        && resultado.getInt(3) == 4028 && resultado.getInt(4) == 1048
                        && resultado.getInt(5) == 128 && resultado.getInt(6) == tamanoDocumento + 28);
            }
        }
    }

    private static void actualizarFirma(Connection conexion, long folio, byte[] firma) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE ordenes SET firma_solicitante = ? WHERE orden_id = ?")) {
            actualizacion.setQueryTimeout(30);
            actualizacion.setBytes(1, firma);
            actualizacion.setLong(2, folio);
            if (actualizacion.executeUpdate() != 1) throw new SQLException("No se pudo preparar la prueba de firma.");
        }
    }

    private static long contar(Connection conexion, String sql, long... identificadores) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setQueryTimeout(30);
            for (int i = 0; i < identificadores.length; i++) consulta.setLong(i + 1, identificadores[i]);
            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) throw new SQLException("No se pudo comprobar el ROLLBACK.");
                return resultado.getLong(1);
            }
        }
    }

    private static String repetir(String texto, int cantidad) {
        StringBuilder resultado = new StringBuilder();
        for (int i = 0; i < cantidad; i++) resultado.append(texto);
        return resultado.toString();
    }

    private static void comprobar(String nombre, boolean correcto) {
        if (!correcto) throw new AssertionError("Falló: " + nombre);
        pruebasCorrectas++;
        System.out.println(pruebasCorrectas + ". " + nombre + ".");
    }

    /** Mantiene una sola transacción real aunque el repositorio abra conexiones y pida COMMIT. */
    static final class PuenteTransaccion implements Driver, AutoCloseable {
        final String url = "jdbc:securevault-prueba:" + UUID.randomUUID();
        private final Connection conexion;
        int commitsInterceptados;

        PuenteTransaccion(Connection conexion) throws SQLException {
            this.conexion = conexion;
            if (conexion.getAutoCommit()) throw new SQLException("La prueba requiere autoCommit=false.");
            DriverManager.registerDriver(this);
        }

        ConexionBD crearConfiguracion() throws IOException {
            String propiedad = "securevault.db.config";
            String rutaAnterior = System.getProperty(propiedad);
            Path temporal = Files.createTempFile("securevault-prueba-bd-", ".properties");
            try {
                Properties propiedades = new Properties();
                propiedades.setProperty("db.url", url);
                propiedades.setProperty("db.user", "prueba-local");
                propiedades.setProperty("db.password", "prueba-local");
                try (Writer escritor = Files.newBufferedWriter(temporal, StandardCharsets.UTF_8)) {
                    propiedades.store(escritor, "Configuracion ficticia del puente; no contiene credenciales reales.");
                }
                System.setProperty(propiedad, temporal.toString());
                return ConexionBD.cargarDesdeArchivo();
            } finally {
                if (rutaAnterior == null) System.clearProperty(propiedad);
                else System.setProperty(propiedad, rutaAnterior);
                Files.deleteIfExists(temporal);
            }
        }

        @Override public Connection connect(String solicitada, Properties propiedades) {
            if (!acceptsURL(solicitada)) return null;
            return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                    new Class<?>[]{Connection.class}, (proxy, metodo, argumentos) -> {
                        String nombre = metodo.getName();
                        if (nombre.equals("close")) return null;
                        if (nombre.equals("commit")) { commitsInterceptados++; return null; }
                        if (nombre.equals("setAutoCommit")) {
                            if (Boolean.TRUE.equals(argumentos[0])) throw new SQLException("COMMIT automático bloqueado en la prueba.");
                            return null;
                        }
                        if (nombre.equals("unwrap") || nombre.equals("createStatement") || nombre.equals("prepareCall"))
                            throw new SQLFeatureNotSupportedException("Operación fuera de la transacción de prueba.");
                        if (nombre.equals("isWrapperFor")) return false;
                        if (nombre.equals("prepareStatement")) {
                            String sql = ((String) argumentos[0]).trim().toUpperCase(Locale.ROOT);
                            if (sql.contains(";") || !(sql.startsWith("SELECT ") || sql.startsWith("INSERT ") || sql.startsWith("UPDATE ")))
                                throw new SQLException("Solo se permiten SELECT, INSERT y UPDATE en la prueba.");
                        }
                        try {
                            Object resultado = metodo.invoke(conexion, argumentos);
                            if (resultado instanceof PreparedStatement) ((PreparedStatement) resultado).setQueryTimeout(30);
                            return resultado;
                        } catch (InvocationTargetException excepcion) {
                            throw excepcion.getCause();
                        }
                    });
        }

        @Override public boolean acceptsURL(String solicitada) { return url.equals(solicitada); }
        @Override public DriverPropertyInfo[] getPropertyInfo(String url, Properties propiedades) { return new DriverPropertyInfo[0]; }
        @Override public int getMajorVersion() { return 1; }
        @Override public int getMinorVersion() { return 0; }
        @Override public boolean jdbcCompliant() { return false; }
        @Override public Logger getParentLogger() { return Logger.getGlobal(); }
        @Override public void close() throws SQLException { DriverManager.deregisterDriver(this); }
    }
}
