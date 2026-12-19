/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.modelo;

import securevault.server2.dominio.NombreUsuario;

/**
 * Modelo inmutable que representa una fila de la tabla 'usuarios' unida con
 * 'roles'. Reutilizado de UserRepository.UserAuthRecord del proyecto original.
 * No tiene setters: una vez leído de MySQL, nadie puede alterar su rol ni su
 * llave en memoria.
 */
/**
 *
 * @author endri
 */
public final class Usuario {

    private final int idUsuario;
    private final NombreUsuario username;
    private final String nombreCompleto;
    private final String passwordHash;
    private final String passwordSalt;
    private final String pinMfaHash;
    private final String pinMfaSalt;
    private final String rol; // "OPERADOR", "AUTORIZADOR" o "AUDITOR"
    private final String llavePublicaRsa;
    private final boolean activo;

    public Usuario(int idUsuario, NombreUsuario username, String nombreCompleto,
            String passwordHash, String passwordSalt, String pinMfaHash,
            String pinMfaSalt, String rol, String llavePublicaRsa, boolean activo) {
        this.idUsuario = idUsuario;
        this.username = username;
        this.nombreCompleto = nombreCompleto;
        this.passwordHash = passwordHash;
        this.passwordSalt = passwordSalt;
        this.pinMfaHash = pinMfaHash;
        this.pinMfaSalt = pinMfaSalt;
        this.rol = rol;
        this.llavePublicaRsa = llavePublicaRsa;
        this.activo = activo;
    }

    public int getIdUsuario() {
        return idUsuario;
    }

    public NombreUsuario getUsername() {
        return username;
    }

    public String getNombreCompleto() {
        return nombreCompleto;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getPasswordSalt() {
        return passwordSalt;
    }

    public String getPinMfaHash() {
        return pinMfaHash;
    }

    public String getPinMfaSalt() {
        return pinMfaSalt;
    }

    public String getRol() {
        return rol;
    }

    public String getLlavePublicaRsa() {
        return llavePublicaRsa;
    }

    public boolean isActivo() {
        return activo;
    }
}
